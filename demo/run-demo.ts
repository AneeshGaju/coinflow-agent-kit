/**
 * 60-second demo: an agent takes a payment through Coinflow over MCP, against the offline mock.
 *
 *   npm run demo
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js"
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js"
import { CoinflowClient } from "../src/client.js"
import { CoinflowMock } from "../src/mock.js"
import { AgentKit, createAgentServer } from "../src/mcp-server.js"
import { signCoinflowWebhook } from "../src/webhook.js"
import { readFileSync } from "node:fs"

const tty = process.stdout.isTTY
const c = (code: number) => (s: string) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s)
const green = c(32), red = c(31), dim = c(2), bold = c(1), cyan = c(36)
const pause = (ms: number) => new Promise((r) => setTimeout(r, process.env.FAST ? 0 : ms))

async function main() {
  const mock = new CoinflowMock("sk_sandbox_demo", "whsec_demo")
  const kit = new AgentKit({
    client: new CoinflowClient({ apiKey: "sk_sandbox_demo", fetch: mock.fetch }),
    caps: { perChargeCents: 10_000, dailyCents: 30_000, currencies: ["USD"] },
    webhookSecret: "whsec_demo",
    merchantId: mock.merchantId,
    paymentIdFromLink: mock.paymentIdFromLink,
  })
  const [a, b] = InMemoryTransport.createLinkedPair()
  const agent = new Client({ name: "agent", version: "0" })
  await Promise.all([createAgentServer(kit).connect(a), agent.connect(b)])
  const tool = async (name: string, args: Record<string, unknown> = {}) => {
    const r = (await agent.callTool({ name, arguments: args })) as { content: { text: string }[]; isError?: boolean }
    return { text: r.content[0]!.text, isError: r.isError === true }
  }
  const webhook = async (label: string, body: string, header: string) => {
    const res = await kit.webhookHandler()(new Request("https://shop.example/coinflow", { method: "POST", headers: { "coinflow-signature": header }, body }))
    const ok = res.status === 200
    const why = ok ? "" : ` ${dim((await res.json() as { error: string }).error)}`
    console.log(`  ${ok ? green("accepted") : red("rejected")}  ${label}${why}`)
    await pause(600)
  }

  console.log(bold("\ncoinflow-agent-kit: an AI agent takes a payment through Coinflow\n"))
  console.log(dim("  Offline mock of Coinflow's API. With a sandbox key the same tools call Coinflow's sandbox.\n"))
  await pause(900)

  console.log(cyan('  User: "Charge customer 42 $25 for 500 credits."\n'))
  const r = await tool("create_checkout_link", { customerId: "customer-42", orderId: "order-1001", amountCents: 2500, description: "500 credits" })
  console.log(`  ${dim("create_checkout_link")}  ${r.text.split("\n")[0]}`)
  await pause(900)
  console.log(`  ${dim("get_payment_status  ")}  ${(await tool("get_payment_status", { orderId: "order-1001" })).text}`)
  await pause(900)

  console.log(cyan("\n  The customer pays. Coinflow sends a Settled webhook.\n"))
  const paymentId = [...mock.checkouts.keys()][0]!
  const { body, header } = mock.settle(paymentId)
  await webhook("Settled, signed by Coinflow", body, header)
  await webhook("the same webhook again (Coinflow retries; handled once)", body, header)
  await webhook("Settled with the amount edited to $2,500", body.replace('"cents":2500', '"cents":250000'), header)
  await webhook("Settled signed with someone else's key", body, signCoinflowWebhook(body, "not-the-key"))
  await webhook("a real Settled captured yesterday, replayed", body, signCoinflowWebhook(body, "whsec_demo", Math.floor(Date.now() / 1000) - 86_400))
  console.log(dim("  Coinflow's published verify snippet signs over the timestamp but never checks its age, so it would accept that last one.\n"))
  await pause(900)
  console.log(`  ${dim("get_payment_status  ")}  ${(await tool("get_payment_status", { orderId: "order-1001" })).text}`)
  await pause(900)

  console.log(cyan("\n  A prompt-injected agent tries to overcharge.\n"))
  for (const [label, args] of [
    ["$950 in one charge", { customerId: "customer-42", orderId: "order-1002", amountCents: 95_000, description: "x" }],
    ["order-1001 again, now for $250", { customerId: "customer-42", orderId: "order-1001", amountCents: 25_000, description: "x" }],
  ] as const) {
    const t = await tool("create_checkout_link", args)
    console.log(`  ${t.isError ? green("refused ") : red("CREATED ")}  ${label.padEnd(32)} ${dim(t.text.replace(/^Refused: /, ""))}`)
    await pause(700)
  }
  let last = { text: "", isError: false }
  for (let i = 0; i < 4; i++) last = await tool("create_checkout_link", { customerId: "customer-42", orderId: `order-20${i}`, amountCents: 9_000, description: "x" })
  console.log(`  ${last.isError ? green("refused ") : red("CREATED ")}  ${"four $90 charges in a row".padEnd(32)} ${dim(last.text.replace(/^Refused: /, ""))}`)
  console.log(`  ${dim("spending_status     ")}  ${(await tool("spending_status")).text}`)
  const vectors = JSON.parse(readFileSync(new URL("../vectors/webhook-vectors.json", import.meta.url), "utf8")).cases.length
  console.log(dim(`\n  npm test: TypeScript and Python verifiers share ${vectors} webhook test vectors.\n`))
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
