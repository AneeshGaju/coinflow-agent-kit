import { beforeEach, describe, expect, it } from "vitest"
import { Client } from "@modelcontextprotocol/sdk/client/index.js"
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js"
import { CoinflowClient, CoinflowApiError, paymentState } from "../src/client.js"
import { CoinflowMock } from "../src/mock.js"
import { AgentKit, createAgentServer } from "../src/mcp-server.js"
import { signCoinflowWebhook } from "../src/webhook.js"

const NOW = 1_800_000_000
let mock: CoinflowMock
let client: CoinflowClient
let kit: AgentKit
let mcp: Client

async function setup(caps = { perChargeCents: 5000, dailyCents: 10000, currencies: ["USD"] }) {
  mock = new CoinflowMock("sk_test", "whsec", "testtest", () => NOW)
  client = new CoinflowClient({ apiKey: "sk_test", fetch: mock.fetch, sleep: async () => {} })
  kit = new AgentKit({ client, caps, webhookSecret: "whsec", now: () => NOW, merchantId: "testtest", paymentIdFromLink: mock.paymentIdFromLink })
  const [a, b] = InMemoryTransport.createLinkedPair()
  mcp = new Client({ name: "agent", version: "0" })
  await Promise.all([createAgentServer(kit).connect(a), mcp.connect(b)])
}
const call = async (name: string, args: Record<string, unknown> = {}) => {
  const r = (await mcp.callTool({ name, arguments: args })) as { content: { text: string }[]; isError?: boolean }
  return { text: r.content[0]!.text, isError: r.isError === true }
}
const deliver = (body: string, header: string) =>
  kit.webhookHandler()(new Request("https://merchant.example/coinflow", { method: "POST", headers: { "coinflow-signature": header }, body }))

describe("CoinflowClient", () => {
  beforeEach(() => setup())
  it("sends the API key, user header and an idempotency key", async () => {
    const r = await client.createCheckoutLink("user-42", { subtotal: { cents: 2500, currency: "USD" } })
    expect(r.link).toMatch(/^https:\/\/sandbox\.coinflow\.cash\//)
    expect(r.idempotencyKey).toMatch(/[0-9a-f-]{36}/)
    expect(mock.requests[0]).toMatchObject({ method: "POST", path: "/api/checkout/link", auth: "sk_test" })
  })
  it("retries 429 and 503 on idempotent calls, and the retry reuses the idempotency key", async () => {
    mock.failNext = { status: 503, count: 2 }
    const r = await client.createCheckoutLink("user-42", { subtotal: { cents: 100, currency: "USD" }, idempotencyKey: "k1" })
    expect(mock.requests).toHaveLength(3)
    expect(mock.checkouts.size).toBe(1)
    expect(r.idempotencyKey).toBe("k1")
  })
  it("doesn't retry a 4xx and surfaces it as CoinflowApiError", async () => {
    const bad = new CoinflowClient({ apiKey: "wrong", fetch: mock.fetch, sleep: async () => {} })
    await expect(bad.getBalance()).rejects.toBeInstanceOf(CoinflowApiError)
    expect(mock.requests).toHaveLength(1)
  })
  it("validates inputs before any request", async () => {
    await expect(client.createCheckoutLink("", { subtotal: { cents: 1, currency: "USD" } })).rejects.toThrow(/userId/)
    await expect(client.createCheckoutLink("u", { subtotal: { cents: 1.5, currency: "USD" } })).rejects.toThrow(/positive integer/)
    expect(() => client.getPayment("../merchant/balance")).toThrow(/invalid payment id/)
    expect(mock.requests).toHaveLength(0)
  })
  it("maps payment states conservatively", () => {
    const p = (status: string) => ({ paymentId: "p", createdAt: "", customer: "", merchant: "", totals: { subtotal: { cents: 1, currency: "USD" }, total: { cents: 1, currency: "USD" } }, cardInfo: { status } })
    expect(paymentState(p("SETTLED"))).toBe("settled")
    expect(paymentState(p("AUTHORIZED"))).toBe("pending")
    expect(paymentState(p("DEPOSITED"))).toBe("pending")
    expect(paymentState(p("CHARGEBACK"))).toBe("disputed")
  })
  it("refuses production unless switched on", () => {
    const prod = new CoinflowClient({ apiKey: "sk_live", env: "prod", fetch: mock.fetch })
    expect(() => new AgentKit({ client: prod, caps: { perChargeCents: 1, dailyCents: 1, currencies: ["USD"] } })).toThrow(/production is off/)
  })
})

describe("agent server", () => {
  beforeEach(() => setup())

  it("creates a checkout, learns it settled from a verified webhook, and reports it", async () => {
    const r = await call("create_checkout_link", { customerId: "user-42", orderId: "ord-1", amountCents: 2500, description: "500 credits" })
    expect(r.isError).toBe(false)
    const paymentId = /paymentId: (\S+)/.exec(r.text)![1]!
    expect((await call("get_payment_status", { paymentId })).text).toMatch(/pending/)
    const { body, header } = mock.settle(paymentId)
    expect((await deliver(body, header)).status).toBe(200)
    expect((await call("get_payment_status", { paymentId })).text).toMatch(/settled \(25\.00 USD\), from a verified Coinflow webhook/)
    expect((await call("list_recent_payments")).text).toMatch(/ord-1\s+25\.00 USD\s+settled/)
    expect((await call("get_payment_status", { orderId: "ord-1" })).text).toMatch(/order ord-1: settled/)
  })

  it("tracks a real-style link with no payment id through the webhook's orderId", async () => {
    const realStyle = async (input: string | URL | Request, init?: RequestInit) => {
      const res = await mock.fetch(input, init)
      if (!String(input).endsWith("/api/checkout/link")) return res
      const { link } = (await res.json()) as { link: string }
      return new Response(JSON.stringify({ link: link.split("?")[0] }), { status: 200 })
    }
    kit = new AgentKit({ client: new CoinflowClient({ apiKey: "sk_test", fetch: realStyle }), caps: { perChargeCents: 5000, dailyCents: 10000, currencies: ["USD"] }, webhookSecret: "whsec", now: () => NOW })
    const c = await kit.createCheckout({ customerId: "u", orderId: "ord-r", amountCents: 700, currency: "USD", description: "x" })
    expect(c.paymentId).toBeUndefined()
    expect((await kit.statusByOrder("ord-r")).state).toBe("open")
    const id = [...mock.checkouts.keys()][0]!
    const { body, header } = mock.settle(id)
    await deliver(body, header)
    expect(await kit.statusByOrder("ord-r")).toMatchObject({ state: "settled", source: "webhook", paymentId: id })
  })

  it("ignores a forged or replayed Settled webhook", async () => {
    const r = await call("create_checkout_link", { customerId: "user-42", orderId: "ord-2", amountCents: 2500, description: "x" })
    const paymentId = /paymentId: (\S+)/.exec(r.text)![1]!
    const { body } = mock.settle(paymentId)
    mock.checkouts.get(paymentId)!.payment.cardInfo = { status: "AUTHORIZED" } // undo the mock, so only the webhook could say settled
    expect((await deliver(body, signCoinflowWebhook(body, "attacker-key", NOW))).status).toBe(401)
    expect((await deliver(body, signCoinflowWebhook(body, "whsec", NOW - 3600))).status).toBe(401)
    expect((await call("get_payment_status", { paymentId })).text).toMatch(/pending/)
  })

  it("refuses a charge over the per-charge cap and stops at the daily cap", async () => {
    expect((await call("create_checkout_link", { customerId: "u", orderId: "big", amountCents: 5001, description: "x" })).text).toMatch(/over the per-charge cap/)
    expect((await call("create_checkout_link", { customerId: "u", orderId: "a", amountCents: 5000, description: "x" })).isError).toBe(false)
    expect((await call("create_checkout_link", { customerId: "u", orderId: "b", amountCents: 5000, description: "x" })).isError).toBe(false)
    expect((await call("create_checkout_link", { customerId: "u", orderId: "c", amountCents: 1, description: "x" })).text).toMatch(/daily cap/)
    expect((await call("spending_status")).text).toMatch(/100\.00 USD of 100\.00 USD/)
  })

  it("returns the same checkout when the agent retries an order, and refuses a changed amount", async () => {
    const a = await call("create_checkout_link", { customerId: "u", orderId: "ord-9", amountCents: 1000, description: "x" })
    const b = await call("create_checkout_link", { customerId: "u", orderId: "ord-9", amountCents: 1000, description: "x" })
    expect(b.text).toBe(a.text)
    expect(mock.checkouts.size).toBe(1)
    expect((await call("create_checkout_link", { customerId: "u", orderId: "ord-9", amountCents: 9000, description: "x" })).text).toMatch(/different amount/)
  })

  it("doesn't count a failed Coinflow call against the cap", async () => {
    mock.failNext = { status: 400, count: 1 }
    expect((await call("create_checkout_link", { customerId: "u", orderId: "f", amountCents: 5000, description: "x" })).text).toMatch(/Coinflow returned 400. Nothing was charged/)
    expect((await call("spending_status")).text).toMatch(/0\.00 USD of/)
  })

  it("rejects currencies that aren't enabled and non-integer cents at the schema", async () => {
    expect((await call("create_checkout_link", { customerId: "u", orderId: "e", amountCents: 100, currency: "EUR", description: "x" })).text).toMatch(/not enabled/)
    const r = await call("create_checkout_link", { customerId: "u", orderId: "g", amountCents: 10.5, description: "x" })
    expect(r.isError).toBe(true)
  })
})
