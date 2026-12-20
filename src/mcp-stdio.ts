/**
 * Run the agent server over stdio (Claude Desktop, Claude Code, any MCP client).
 *
 *   COINFLOW_API_KEY=...            sandbox key from sandbox-merchant.coinflow.cash
 *   COINFLOW_ENV=sandbox|prod       default sandbox
 *   COINFLOW_ALLOW_PRODUCTION=1     required for prod
 *   COINFLOW_PER_CHARGE_CENTS=5000  COINFLOW_DAILY_CENTS=50000  COINFLOW_CURRENCIES=USD
 *   COINFLOW_MERCHANT_ID=...        your merchant id: webhooks for any other merchant are ignored
 *   COINFLOW_OFFLINE=1              use the built-in mock instead of Coinflow (no key needed)
 *
 * A cap that isn't a positive whole number stops the server at start-up rather than running uncapped.
 */
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js"
import { CoinflowClient, type CoinflowEnv } from "./client.js"
import { AgentKit, createAgentServer } from "./mcp-server.js"
import { CoinflowMock } from "./mock.js"

const env = (process.env.COINFLOW_ENV ?? "sandbox") as CoinflowEnv
const offline = process.env.COINFLOW_OFFLINE === "1"
const mock = offline ? new CoinflowMock("offline-key", "offline-secret") : undefined
const client = new CoinflowClient({ apiKey: offline ? "offline-key" : (process.env.COINFLOW_API_KEY ?? ""), env, fetch: mock?.fetch })
const kit = new AgentKit({
  client,
  allowProduction: process.env.COINFLOW_ALLOW_PRODUCTION === "1",
  merchantId: offline ? mock!.merchantId : process.env.COINFLOW_MERCHANT_ID || undefined,
  paymentIdFromLink: mock?.paymentIdFromLink,
  caps: {
    perChargeCents: Number(process.env.COINFLOW_PER_CHARGE_CENTS ?? 5000),
    dailyCents: Number(process.env.COINFLOW_DAILY_CENTS ?? 50000),
    currencies: (process.env.COINFLOW_CURRENCIES ?? "USD").split(","),
  },
})
await createAgentServer(kit).connect(new StdioServerTransport())
