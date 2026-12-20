# coinflow-agent-kit

Let an AI agent take payments through [Coinflow](https://coinflow.cash) without handing it your API key or an open checkbook.

Coinflow publishes frontend SDKs and a docs-search MCP server. This adds the server side an agent needs:

- **MCP server** (`src/mcp-server.ts`): `create_checkout_link`, `get_payment_status`, `list_recent_payments`, `spending_status`. Per-charge and daily caps set by the operator, not the agent. One checkout per order id, so an agent retrying can't double-charge. Sandbox unless production is switched on. Status comes from verified webhooks first, then the API.
- **Webhook verification** for TypeScript (`src/webhook.ts`) and Python (`python/coinflow_webhook.py`, standard library only): Coinflow's `t=…,v1=…` HMAC scheme plus a timestamp window, length-safe comparison, key rotation, strict UTF-8 and JSON, and a Web-standard handler with deduplication that releases the key when your handler fails.
- **29 shared test vectors** (`vectors/webhook-vectors.json`) that both verifiers must agree on, including tampered amounts, re-serialized JSON, replays and malformed headers.
- **A typed server client** (`src/client.ts`) for checkout links, payments and balance, with retries on 429 and 5xx and the API key redacted from errors.
- **An offline Coinflow mock** (`src/mock.ts`) that creates checkouts and emits signed Settled webhooks, so tests, CI and the demo need no account.

```
npm install
npm test        # 116 TypeScript + 11 Python tests
npm run demo    # 60 seconds
COINFLOW_OFFLINE=1 npm run mcp            # MCP server over stdio against the mock
COINFLOW_API_KEY=... npm run mcp          # against your Coinflow sandbox
```

Unofficial. Built from Coinflow's public docs and its coinflow-skills repo; not affiliated with Coinflow.

## Why the webhook check matters for agents

An agent decides "paid, deliver the credits" from a Settled event, so a forged or replayed one is a free product. The verify snippet in Coinflow's docs signs over the timestamp but never checks its age, so a Settled captured once (from a log, a proxy, a shared staging endpoint) verifies forever. Its Node version also passes signatures of different lengths to `crypto.timingSafeEqual`, which throws instead of returning false, so a malformed header becomes a 500 rather than a 401. Both are covered by tests in `test/webhook.test.ts` against a copy of the snippet.

## What the agent can and can't do

| The agent tries | Result |
| --- | --- |
| Charge $25 for an order | checkout link created |
| Same order again | same link back, nothing new created |
| Same order, new amount | refused |
| One charge over the per-charge cap | refused |
| Many charges past the daily cap | refused at the cap |
| Mark an order paid with a forged, tampered, replayed, other-merchant, wrong-amount or wrong-customer Settled | ignored |
| Raise its own caps | not possible: caps come from config |

## Limits

- Not tested against a live Coinflow account yet. The free sandbox at sandbox-merchant.coinflow.cash runs the same code with a key.
- The 300-second window assumes Coinflow signs each retry afresh. If retries reuse the original `t`, widen `toleranceSec` and rely on deduplication; check this in sandbox.
- `paymentState` reads card payments (`cardInfo.status`). ACH, PIX and crypto payments rely on the webhook.
- Caps limit checkouts created, not money collected, and count each currency separately.
- A stolen validation key defeats any verifier.

## Related

- ACK v2 reference verifier for Catena Labs: github.com/AneeshGaju/ack-verify
- KYAPay token exchange for Skyfire: github.com/AneeshGaju/kyapay-exchange

## License

MIT
