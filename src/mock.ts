/**
 * An offline stand-in for Coinflow: the endpoints the kit uses, plus a way to "pay" a checkout
 * and receive the signed Settled webhook Coinflow would send. Tests and the demo run on it, so
 * nothing needs an account.
 */
import { randomUUID } from "node:crypto"
import { signCoinflowWebhook } from "./webhook.js"
import type { CheckoutLinkArgs, Payment } from "./client.js"

interface MockCheckout {
  paymentId: string
  userId: string
  args: CheckoutLinkArgs
  payment: Payment
}

export class CoinflowMock {
  readonly checkouts = new Map<string, MockCheckout>()
  private byIdempotency = new Map<string, string>()
  readonly requests: { method: string; path: string; auth: string | null }[] = []
  /** Fail the next N requests with this status (429, 503...) to exercise retries. */
  failNext: { status: number; count: number } = { status: 0, count: 0 }

  constructor(
    readonly apiKey: string,
    readonly webhookSecret: string,
    readonly merchantId = "testtest",
    private readonly clock: () => number = () => Math.floor(Date.now() / 1000),
  ) {}

  /** A fetch implementation to hand to CoinflowClient. */
  fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url)
    const method = (init?.method ?? "GET").toUpperCase()
    const headers = new Headers(init?.headers)
    this.requests.push({ method, path: url.pathname, auth: headers.get("authorization") })
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } })
    if (this.failNext.count > 0) {
      this.failNext.count--
      return json(this.failNext.status, { message: "mock failure" })
    }
    if (headers.get("authorization") !== this.apiKey) return json(401, { message: "Unauthorized" })

    if (method === "POST" && url.pathname === "/api/checkout/link") {
      const userId = headers.get("x-coinflow-auth-user-id")
      if (!userId) return json(400, { message: "x-coinflow-auth-user-id is required" })
      const args = JSON.parse(String(init?.body ?? "{}")) as CheckoutLinkArgs
      const prior = args.idempotencyKey ? this.byIdempotency.get(args.idempotencyKey) : undefined
      const paymentId = prior ?? randomUUID()
      if (!prior) {
        const now = new Date(this.clock() * 1000).toISOString()
        this.checkouts.set(paymentId, {
          paymentId,
          userId,
          args,
          payment: {
            paymentId,
            createdAt: now,
            customer: userId,
            merchant: this.merchantId,
            totals: { subtotal: args.subtotal, total: args.subtotal }, // fees are added when it settles
            outstanding: args.subtotal,
            cardInfo: { status: "AUTHORIZED" },
            webhookInfo: args.webhookInfo,
          },
        })
        if (args.idempotencyKey) this.byIdempotency.set(args.idempotencyKey, paymentId)
      }
      return json(200, { link: `https://sandbox.coinflow.cash/purchase-v2/${this.merchantId}?checkout=${paymentId}` })
    }
    const m = /^\/api\/merchant\/payments\/([^/]+)$/.exec(url.pathname)
    if (method === "GET" && m) {
      const c = this.checkouts.get(decodeURIComponent(m[1]!))
      return c ? json(200, c.payment) : json(404, { message: "Payment not found" })
    }
    if (method === "GET" && url.pathname === "/api/merchant/balance") return json(200, { usdc: { cents: 0, currency: "USD" } })
    return json(404, { message: `mock has no route for ${method} ${url.pathname}` })
  }

  /** The mock's links carry the payment id as ?checkout=; Coinflow's documented response doesn't. */
  paymentIdFromLink = (link: string): string => {
    const id = new URL(link).searchParams.get("checkout")
    if (!id) throw new Error(`not a mock checkout link: ${link}`)
    return id
  }

  /** The customer pays: mark settled and return the webhook Coinflow would POST. */
  settle(paymentId: string, opts: { at?: number } = {}): { body: string; header: string } {
    const c = this.checkouts.get(paymentId)
    if (!c) throw new Error(`unknown payment ${paymentId}`)
    c.payment.cardInfo = { status: "SETTLED" }
    c.payment.outstanding = { cents: 0, currency: c.args.subtotal.currency }
    // As in Coinflow's Settled example: total = subtotal + fees (500 + 46 = 546).
    const fees = { cents: Math.round(c.args.subtotal.cents * 0.0185), currency: c.args.subtotal.currency }
    const total = { cents: c.args.subtotal.cents + fees.cents, currency: c.args.subtotal.currency }
    c.payment.totals = { subtotal: c.args.subtotal, fees, total }
    const body = JSON.stringify({
      eventType: "Settled",
      category: "Purchase",
      created: new Date((opts.at ?? this.clock()) * 1000).toISOString(),
      data: {
        id: paymentId,
        subtotal: c.args.subtotal,
        fees,
        total,
        merchantId: this.merchantId,
        customerId: c.userId,
        rawCustomerId: c.userId,
        webhookInfo: c.args.webhookInfo,
      },
    })
    return { body, header: signCoinflowWebhook(body, this.webhookSecret, opts.at ?? this.clock()) }
  }
}
