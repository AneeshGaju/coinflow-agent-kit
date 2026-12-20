/**
 * Adversarial review: each test is an attack on the kit and asserts it is blocked.
 * Webhook parity cases run through both verifiers (TypeScript here, Python via test/parity.py).
 */
import { beforeEach, describe, expect, it } from "vitest"
import { createHmac } from "node:crypto"
import { execFileSync } from "node:child_process"
import { fileURLToPath } from "node:url"
import { Client } from "@modelcontextprotocol/sdk/client/index.js"
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js"
import { CoinflowClient } from "../src/client.js"
import { CoinflowMock } from "../src/mock.js"
import { AgentKit, createAgentServer, type Caps } from "../src/mcp-server.js"
import { coinflowWebhookHandler, signCoinflowWebhook, verifyCoinflowWebhook, WebhookError, type CoinflowEvent } from "../src/webhook.js"

const SECRET = "whsec_review"
const NOW = 1_800_000_000

const hmac = (t: string, body: Buffer | string, s = SECRET) => createHmac("sha256", s).update(`${t}.`).update(body).digest("hex")
const event = (data: Record<string, unknown> = { id: "p1" }, eventType = "Settled") => JSON.stringify({ eventType, category: "Purchase", created: "2027-01-15T08:00:00.000Z", data })

// ---------------------------------------------------------------------------------------------
// A. Webhook verifier: TypeScript and Python must agree on every input.
// ---------------------------------------------------------------------------------------------

interface ParityCase {
  name: string
  header: string
  body?: string
  bodyBase64?: string
  expect: string
}

function parityCases(): ParityCase[] {
  const body = event()
  const sig = hmac(String(NOW), body)
  const ok = `t=${NOW},v1=${sig}`
  const signedBytes = (b: Buffer) => ({ bodyBase64: b.toString("base64"), header: `t=${NOW},v1=${hmac(String(NOW), b)}` })
  const arabic = String(NOW).replace(/\d/g, (d) => String.fromCharCode(0x0660 + Number(d)))
  const invalidUtf8 = Buffer.concat([Buffer.from('{"eventType":"Settled","category":"Purchase","created":"x","data":{"id":"'), Buffer.from([0xff, 0xfe]), Buffer.from('"}}')])
  const nan = Buffer.from('{"eventType":"Settled","category":"Purchase","created":"x","data":{"id":"p1","subtotal":{"cents":NaN,"currency":"USD"}}}')
  const lone = '{"eventType":"Settled","category":"Purchase","created":"x","data":{"id":"\ud800"}}'
  return [
    { name: "baseline", header: ok, body, expect: "ok" },
    { name: "tab after comma", header: `t=${NOW},\tv1=${sig}`, body, expect: "ok" },
    { name: "spaces around every part", header: `  t=${NOW} ,  v1=${sig}  `, body, expect: "ok" },
    { name: "BOM before t", header: `\ufefft=${NOW},v1=${sig}`, body, expect: "malformed_header" },
    { name: "NEL (U+0085) after v1", header: `t=${NOW},v1=${sig}\u0085`, body, expect: "bad_signature" },
    { name: "file separator (U+001C) before v1", header: `t=${NOW},\u001cv1=${sig}`, body, expect: "no_signature" },
    { name: "no-break space before v1", header: `t=${NOW},\u00a0v1=${sig}`, body, expect: "no_signature" },
    { name: "Arabic-Indic digits in t", header: `t=${arabic},v1=${sig}`, body, expect: "malformed_header" },
    { name: "t with '+'", header: `t=+${NOW},v1=${sig}`, body, expect: "malformed_header" },
    { name: "t with '-'", header: `t=-${NOW},v1=${sig}`, body, expect: "malformed_header" },
    { name: "t with leading zeros, signature over the normalized t", header: `t=00${NOW},v1=${sig}`, body, expect: "bad_signature" },
    { name: "t with leading zeros, signed literally", header: `t=00${NOW},v1=${hmac(`00${NOW}`, body)}`, body, expect: "ok" },
    { name: "t 12 digits (year 33658)", header: `t=999999999999,v1=${hmac("999999999999", body)}`, body, expect: "from_future" },
    { name: "t 13 digits", header: `t=1${"0".repeat(12)},v1=${sig}`, body, expect: "malformed_header" },
    { name: "t with decimal", header: `t=${NOW}.0,v1=${sig}`, body, expect: "malformed_header" },
    { name: "empty v1", header: `t=${NOW},v1=`, body, expect: "bad_signature" },
    { name: "empty v1 then good v1", header: `t=${NOW},v1=,v1=${sig}`, body, expect: "ok" },
    { name: "duplicate good v1", header: `t=${NOW},v1=${sig},v1=${sig}`, body, expect: "ok" },
    { name: "uppercase key V1", header: `t=${NOW},V1=${sig}`, body, expect: "no_signature" },
    { name: "uppercase key T", header: `T=${NOW},v1=${sig}`, body, expect: "malformed_header" },
    { name: "v1 with 0x prefix", header: `t=${NOW},v1=0x${sig}`, body, expect: "bad_signature" },
    { name: "v1 with inner space", header: `t=${NOW},v1=${sig.slice(0, 10)} ${sig.slice(10)}`, body, expect: "bad_signature" },
    { name: "v1 one char short", header: `t=${NOW},v1=${sig.slice(1)}`, body, expect: "bad_signature" },
    { name: "v1 with Unicode fullwidth digit", header: `t=${NOW},v1=${sig.slice(0, 63)}\uff10`, body, expect: "bad_signature" },
    { name: "trailing comma", header: `${ok},`, body, expect: "malformed_header" },
    { name: "only commas", header: ",,,", body, expect: "malformed_header" },
    { name: "whitespace header", header: "   ", body, expect: "malformed_header" },
    { name: "10,000 bogus v1 then the good one", header: `t=${NOW},${"v1=00,".repeat(10_000)}v1=${sig}`, body, expect: "ok" },
    { name: "header of 200 kB", header: `t=${NOW},v0=${"a".repeat(200_000)},v1=${sig}`, body, expect: "ok" },
    { name: "unicode body", header: `t=${NOW},v1=${hmac(String(NOW), event({ id: "p1", note: "café ☕ 𝄞" }))}`, body: event({ id: "p1", note: "café ☕ 𝄞" }), expect: "ok" },
    { name: "CRLF pretty-printed body", ...signedBytes(Buffer.from(JSON.stringify(JSON.parse(body), null, 2).replace(/\n/g, "\r\n"))), expect: "ok" },
    { name: "BOM-prefixed body, validly signed", ...signedBytes(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(body)])), expect: "body_not_json" },
    { name: "invalid UTF-8 inside a string, validly signed", ...signedBytes(invalidUtf8), expect: "body_not_json" },
    { name: "NaN in body, validly signed", ...signedBytes(nan), expect: "body_not_json" },
    { name: "data is an array, validly signed", ...signedBytes(Buffer.from('{"eventType":"Settled","data":[]}')), expect: "body_not_json" },
    { name: "eventType is a number, validly signed", ...signedBytes(Buffer.from('{"eventType":1,"data":{}}')), expect: "body_not_json" },
    { name: "top-level array, validly signed", ...signedBytes(Buffer.from("[]")), expect: "body_not_json" },
    { name: "JSON nested 64 levels, validly signed", ...signedBytes(Buffer.from(`{"eventType":"Settled","data":{"x":${"[".repeat(62)}${"]".repeat(62)}}}`)), expect: "ok" },
    { name: "JSON nested 5,000 levels, validly signed", ...signedBytes(Buffer.from(`{"eventType":"Settled","data":{"x":${"[".repeat(5000)}${"]".repeat(5000)}}}`)), expect: "body_not_json" },
    { name: "brackets inside strings don't count as nesting", ...signedBytes(Buffer.from(`{"eventType":"Settled","data":{"x":"${"[".repeat(500)}\\\"{"}}`)), expect: "ok" },
    { name: "string body with a lone surrogate", header: `t=${NOW},v1=${hmac(String(NOW), Buffer.from(lone, "utf8"))}`, body: lone, expect: "body_not_raw" },
  ]
}

function tsVerdict(c: ParityCase): string {
  try {
    verifyCoinflowWebhook({ rawBody: c.bodyBase64 ? new Uint8Array(Buffer.from(c.bodyBase64, "base64")) : c.body!, header: c.header, secret: SECRET, toleranceSec: 300, now: NOW })
    return "ok"
  } catch (e) {
    return e instanceof WebhookError ? e.code : `crash:${(e as Error).name}`
  }
}

function pyVerdicts(cases: ParityCase[]): string[] {
  const driver = fileURLToPath(new URL("./parity.py", import.meta.url))
  const input = JSON.stringify(cases.map((c) => ({ ...c, secret: SECRET, tol: 300, now: NOW })))
  return JSON.parse(execFileSync("python3", ["-I", driver], { input, encoding: "utf8", maxBuffer: 64 << 20 }))
}

describe("webhook parity: TypeScript and Python give the same verdict", () => {
  const cases = parityCases()
  const py = pyVerdicts(cases)
  cases.forEach((c, i) =>
    it(c.name, () => {
      const ts = tsVerdict(c)
      expect({ ts, py: py[i] }).toEqual({ ts: c.expect, py: c.expect })
    }),
  )
})

describe("webhook dedupe", () => {
  it("doesn't drop a second id-less event as a duplicate of the first", async () => {
    const seen: CoinflowEvent[] = []
    const h = coinflowWebhookHandler({ secret: SECRET, onEvent: (e) => void seen.push(e), now: () => NOW })
    const post = (body: string) => h(new Request("https://m.example/cf", { method: "POST", headers: { "coinflow-signature": signCoinflowWebhook(body, SECRET, NOW) }, body }))
    const kyc = (email: string) => JSON.stringify({ eventType: "KYC Success", category: "KYC", created: "x", data: { wallet: email, blockchain: "user", email } })
    expect((await post(kyc("a@example.com"))).status).toBe(200)
    expect((await post(kyc("b@example.com"))).status).toBe(200)
    expect((await post(kyc("b@example.com"))).status).toBe(200) // a true redelivery is still handled once
    expect(seen.map((e) => e.data.email)).toEqual(["a@example.com", "b@example.com"])
  })
})

// ---------------------------------------------------------------------------------------------
// B. Agent server: settlement, caps, retries, ids, secrets.
// ---------------------------------------------------------------------------------------------

const CAPS: Caps = { perChargeCents: 5000, dailyCents: 10_000, currencies: ["USD"] }
let mock: CoinflowMock
let kit: AgentKit
let mcp: Client
let clock = NOW

async function setup(o: { caps?: Caps; merchantId?: string; fetch?: typeof fetch } = {}) {
  clock = NOW
  mock = new CoinflowMock("sk_test_review", SECRET, "merchant-a", () => clock)
  const client = new CoinflowClient({ apiKey: "sk_test_review", fetch: o.fetch ?? mock.fetch, sleep: async () => {} })
  kit = new AgentKit({ client, caps: o.caps ?? CAPS, webhookSecret: SECRET, now: () => clock, merchantId: o.merchantId ?? "merchant-a", paymentIdFromLink: (l) => mock.paymentIdFromLink(l) })
  const [a, b] = InMemoryTransport.createLinkedPair()
  mcp = new Client({ name: "attacker", version: "0" })
  await Promise.all([createAgentServer(kit).connect(a), mcp.connect(b)])
}
const call = async (name: string, args: Record<string, unknown> = {}) => {
  const r = (await mcp.callTool({ name, arguments: args })) as { content: { text: string }[]; isError?: boolean }
  return { text: r.content[0]!.text, isError: r.isError === true }
}
const deliver = (body: string, header = signCoinflowWebhook(body, SECRET, clock)) =>
  kit.webhookHandler()(new Request("https://m.example/cf", { method: "POST", headers: { "coinflow-signature": header }, body }))
const order = async (orderId: string, amountCents = 2500, customerId = "cust-1") => {
  const c = await kit.createCheckout({ customerId, orderId, amountCents, currency: "USD", description: "x" })
  return c.paymentId!
}
/** A Settled webhook the way Coinflow sends it, with any field overridden. */
const settled = (paymentId: string, over: Record<string, unknown> = {}) =>
  event({ id: paymentId, subtotal: { cents: 2500, currency: "USD" }, fees: { cents: 46, currency: "USD" }, total: { cents: 2546, currency: "USD" }, merchantId: "merchant-a", customerId: "cust-1", rawCustomerId: "cust-1", webhookInfo: { orderId: "ord-1" }, ...over })

describe("agent server: what counts as settled", () => {
  beforeEach(() => setup())

  it("accepts the genuine Settled webhook", async () => {
    const id = await order("ord-1")
    expect((await deliver(mock.settle(id).body)).status).toBe(200)
    expect((await kit.statusByOrder("ord-1")).state).toBe("settled")
  })
  it("ignores a Settled for another merchant's payment (signed with a shared or rotated key)", async () => {
    const id = await order("ord-1")
    await deliver(settled(id, { merchantId: "merchant-b" }))
    expect((await kit.statusByOrder("ord-1")).state).not.toBe("settled")
  })
  it("ignores a Settled that only borrows this order's webhookInfo.orderId from another, cheaper payment", async () => {
    await order("ord-1")
    // webhookInfo is set by whoever starts a checkout (the SDK takes it from the browser).
    await deliver(settled("someone-elses-payment", { subtotal: { cents: 1, currency: "USD" }, total: { cents: 2, currency: "USD" } }))
    expect((await kit.statusByOrder("ord-1")).state).not.toBe("settled")
  })
  it("ignores a Settled for this payment id with a different amount", async () => {
    const id = await order("ord-1")
    await deliver(settled(id, { subtotal: { cents: 2499, currency: "USD" } }))
    expect((await kit.statusByOrder("ord-1")).state).not.toBe("settled")
    await deliver(settled(id, { subtotal: { cents: 2500, currency: "EUR" } }))
    expect((await kit.statusByOrder("ord-1")).state).not.toBe("settled")
  })
  it("ignores a Settled for this payment id paid by a different customer", async () => {
    const id = await order("ord-1")
    await deliver(settled(id, { customerId: "cust-2", rawCustomerId: "cust-2" }))
    expect((await kit.statusByOrder("ord-1")).state).not.toBe("settled")
  })
  it("doesn't report 'settled' for a payment id this server never created", async () => {
    await deliver(settled("pay-not-ours", { webhookInfo: { orderId: "never-created" } }))
    const r = await call("get_payment_status", { paymentId: "pay-not-ours" })
    expect(r.text).not.toMatch(/settled/)
    expect(r.isError).toBe(true)
    expect((await call("get_payment_status", { orderId: "never-created" })).isError).toBe(true)
  })
  it("a later Refund or lost chargeback stops the order reading as settled", async () => {
    const id = await order("ord-1")
    await deliver(mock.settle(id).body)
    await deliver(JSON.stringify({ eventType: "Refund", category: "Purchase", created: "x", data: { id: "refund-1", paymentId: id, totals: { subtotal: { cents: 2500, currency: "USD" } } } }))
    expect((await kit.statusByOrder("ord-1")).state).toBe("refunded")
    expect((await call("get_payment_status", { paymentId: id })).text).toMatch(/refunded/)
    const id2 = await order("ord-2", 1000)
    await deliver(mock.settle(id2).body)
    await deliver(event({ id: id2, chargebackId: "cb1", subtotal: { cents: 1000, currency: "USD" }, customerId: "cust-1" }, "Card Payment Chargeback Opened"))
    expect((await kit.statusByOrder("ord-2")).state).toBe("disputed")
  })
})

describe("agent server: caps", () => {
  beforeEach(() => setup())

  it("concurrent calls for one order return one real checkout, never an empty link", async () => {
    const rs = await Promise.all([1, 2, 3].map(() => call("create_checkout_link", { customerId: "c", orderId: "same", amountCents: 1000, description: "x" })))
    for (const r of rs) expect(r.text).toMatch(/: https:\/\//)
    expect(new Set(rs.map((r) => r.text)).size).toBe(1)
    expect(mock.checkouts.size).toBe(1)
  })
  it("concurrent distinct orders can't pass the daily cap", async () => {
    const rs = await Promise.all(Array.from({ length: 10 }, (_, i) => call("create_checkout_link", { customerId: "c", orderId: `o${i}`, amountCents: 5000, description: "x" })))
    expect(rs.filter((r) => !r.isError)).toHaveLength(2)
    expect(mock.checkouts.size).toBe(2)
  })
  it("refuses caps that aren't positive whole numbers (NaN from a bad env var disabled every cap)", () => {
    const client = new CoinflowClient({ apiKey: "k", fetch: mock.fetch })
    for (const bad of [NaN, 0, -1, 1.5, Infinity])
      expect(() => new AgentKit({ client, caps: { perChargeCents: bad, dailyCents: 100, currencies: ["USD"] } })).toThrow(/caps/)
    expect(() => new AgentKit({ client, caps: { perChargeCents: 100, dailyCents: NaN, currencies: ["USD"] } })).toThrow(/caps/)
    expect(() => new AgentKit({ client, caps: { perChargeCents: 100, dailyCents: 100, currencies: [] } })).toThrow(/caps/)
  })
  it("treats currency case as the same currency, in config and in calls", async () => {
    await setup({ caps: { ...CAPS, currencies: ["usd"] } })
    expect((await call("create_checkout_link", { customerId: "c", orderId: "a", amountCents: 5000, currency: "usd", description: "x" })).isError).toBe(false)
    expect((await kit.createCheckout({ customerId: "c", orderId: "b", amountCents: 5000, currency: "Usd", description: "x" })).amount.currency).toBe("USD")
    await expect(kit.createCheckout({ customerId: "c", orderId: "c", amountCents: 1, currency: "uSD", description: "x" })).rejects.toThrow(/daily cap/)
  })
  it("refuses zero, negative, fractional, unsafe and non-number amounts at the kit (not only at the schema)", async () => {
    for (const amountCents of [0, -1, -0, 0.5, 1e21, Number.MAX_SAFE_INTEGER + 2, NaN, Infinity, "100" as unknown as number])
      await expect(kit.createCheckout({ customerId: "c", orderId: `x${String(amountCents)}`, amountCents, currency: "USD", description: "x" })).rejects.toThrow()
    expect(mock.checkouts.size).toBe(0)
  })
  it("rolling window: a charge counts for exactly 24 hours", async () => {
    await order("w1", 5000)
    await order("w2", 5000)
    clock = NOW + 86_399
    await expect(order("w3", 1)).rejects.toThrow(/daily cap/)
    clock = NOW + 86_400
    await expect(order("w3", 5000)).resolves.toBeTruthy()
  })
  it("the same order id can't be reused for a new amount after the window", async () => {
    await order("ord-9", 1000)
    clock = NOW + 3 * 86_400
    await expect(order("ord-9", 5000)).rejects.toThrow(/different amount/)
  })
})

describe("agent server: retries and double charges", () => {
  it("a response lost after Coinflow created the checkout, then retried, yields one checkout", async () => {
    let n = 0
    const flaky: typeof fetch = async (input, init) => {
      const res = await mock.fetch(input as string, init)
      return ++n === 1 ? new Response("upstream reset", { status: 502 }) : res
    }
    await setup({ fetch: flaky })
    expect((await call("create_checkout_link", { customerId: "c", orderId: "r1", amountCents: 1000, description: "x" })).isError).toBe(false)
    expect(mock.checkouts.size).toBe(1)
  })
  it("a timeout surfaced to the agent, then the agent's retry of the order, yields one checkout", async () => {
    let n = 0
    const timesOut: typeof fetch = async (input, init) => {
      const res = await mock.fetch(input as string, init)
      if (++n === 1) throw new DOMException("The operation was aborted due to timeout", "TimeoutError")
      return res
    }
    await setup({ fetch: timesOut })
    expect((await call("create_checkout_link", { customerId: "c", orderId: "r2", amountCents: 1000, description: "x" })).isError).toBe(true)
    expect((await call("create_checkout_link", { customerId: "c", orderId: "r2", amountCents: 1000, description: "x" })).isError).toBe(false)
    expect(mock.checkouts.size).toBe(1)
  })
})

describe("agent server: ids, headers and secrets", () => {
  beforeEach(() => setup())

  it("path traversal through a payment id never reaches the network", async () => {
    for (const paymentId of ["../balance", "..%2fbalance", "a/../../balance", "a?x=1", "a#b", "%2e%2e"])
      expect((await call("get_payment_status", { paymentId })).isError).toBe(true)
    expect(mock.requests).toHaveLength(0)
  })
  it("header injection through a customer id is refused before any request", async () => {
    const r = await call("create_checkout_link", { customerId: "c\r\nx-coinflow-auth-merchant-id: other", orderId: "h1", amountCents: 100, description: "x" })
    expect(r.text).toMatch(/^Refused/)
    expect(mock.requests).toHaveLength(0)
  })
  it("control characters in an order id are refused", async () => {
    expect((await call("create_checkout_link", { customerId: "c", orderId: "o\u0000\n1", amountCents: 100, description: "x" })).text).toMatch(/^Refused/)
  })
  it("an API key with a CR/LF in it (a pasted env var) is refused without echoing the key", () => {
    let msg = ""
    try {
      new CoinflowClient({ apiKey: "sk_live_TOPSECRET\r\nX-Evil: 1" })
    } catch (e) {
      msg = (e as Error).message
    }
    expect(msg).toMatch(/apiKey/)
    expect(msg).not.toMatch(/TOPSECRET/)
  })
  it("an unexpected error never reaches the agent with the API key or Coinflow's response body in it", async () => {
    const leaky: typeof fetch = async (_i, init) => {
      throw new Error(`socket hang up; headers=${JSON.stringify(init?.headers)}`)
    }
    await setup({ fetch: leaky })
    const r = await call("create_checkout_link", { customerId: "c", orderId: "l1", amountCents: 100, description: "x" })
    expect(r.isError).toBe(true)
    expect(r.text).not.toMatch(/sk_test_review/)
  })
  it("CoinflowApiError redacts the key if Coinflow's error body echoes it", async () => {
    const echo: typeof fetch = async (_i, init) => new Response(`bad key ${new Headers(init?.headers).get("authorization")}`, { status: 401 })
    const c = new CoinflowClient({ apiKey: "sk_test_review", fetch: echo })
    await expect(c.getBalance()).rejects.toSatisfy((e: Error & { body?: string }) => !e.message.includes("sk_test_review") && !e.body!.includes("sk_test_review"))
  })
})
