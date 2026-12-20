/**
 * A small server-side client for the Coinflow endpoints an agent needs. Paths, headers and
 * shapes follow docs.coinflow.cash's API reference (Get Checkout Link, Get Payment By ID,
 * Get Coinflow Balance) and the coinflow-skills repo. Coinflow's published SDKs are frontend
 * ones, so this is a server half. Unofficial: not written or reviewed by Coinflow.
 */
export type CoinflowEnv = "sandbox" | "prod"

export const BASE_URL: Record<CoinflowEnv, string> = {
  sandbox: "https://api-sandbox.coinflow.cash",
  prod: "https://api.coinflow.cash",
}

export interface Money {
  cents: number
  currency: string
}

export interface CheckoutLinkArgs {
  subtotal: Money
  email?: string
  blockchain?: "solana" | "eth" | "polygon" | "base" | "arbitrum" | "monad" | "tempo"
  settlementType?: "USDC" | "Credits"
  allowedPaymentMethods?: string[]
  chargebackProtectionData?: { productName: string; productType: string; quantity: number; rawProductData?: unknown }[]
  webhookInfo?: Record<string, unknown>
  expiresIn?: { seconds: number } | { minutes: number } | { hours: number }
  /** Sent so a retried request can't create a second checkout. Generated if omitted. */
  idempotencyKey?: string
  [extra: string]: unknown
}

/** The parts of Get Payment By ID the kit reads. Coinflow returns many more fields. */
export interface Payment {
  paymentId: string
  createdAt: string
  customer: string
  merchant: string
  totals: { subtotal: Money; total: Money; [k: string]: unknown }
  outstanding?: Money
  cardInfo?: { status: "AUTHORIZED" | "DEPOSITED" | "SETTLED" | "REFUNDED" | "FAILED" | "CHARGEBACK" | "CHARGEBACK_LOST" | "CHARGEBACK_WON" | "VOIDED" | string }
  error?: string
  webhookInfo?: unknown
  [k: string]: unknown
}

export class CoinflowApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly body: string,
    public readonly path: string,
  ) {
    super(`Coinflow ${status} on ${path}: ${body.slice(0, 200)}`)
    this.name = "CoinflowApiError"
  }
}

export interface ClientOptions {
  apiKey: string
  env?: CoinflowEnv
  /** Override for tests and the offline mock. */
  baseUrl?: string
  fetch?: typeof fetch
  /** Retries on 429 and 5xx for idempotent calls. Default 2. */
  retries?: number
  timeoutMs?: number
  sleep?: (ms: number) => Promise<void>
}

export class CoinflowClient {
  readonly env: CoinflowEnv
  private readonly base: string
  private readonly f: typeof fetch

  constructor(private readonly o: ClientOptions) {
    if (!o.apiKey) throw new Error("CoinflowClient: apiKey is required")
    // Never echo the key: a CR/LF here would otherwise surface in fetch's "invalid header value" error.
    if (!/^[\x21-\x7e]+$/.test(o.apiKey)) throw new Error("CoinflowClient: apiKey contains spaces, line breaks or non-ASCII characters (check how the env var was set)")
    this.env = o.env ?? "sandbox"
    this.base = (o.baseUrl ?? BASE_URL[this.env]).replace(/\/$/, "")
    this.f = o.fetch ?? fetch
  }

  private async call<T>(method: "GET" | "POST", path: string, opts: { userId?: string; body?: unknown; idempotent: boolean }): Promise<T> {
    const headers: Record<string, string> = { Authorization: this.o.apiKey, accept: "application/json" }
    if (opts.userId) headers["x-coinflow-auth-user-id"] = opts.userId
    if (opts.body !== undefined) headers["content-type"] = "application/json"
    const attempts = 1 + (opts.idempotent ? (this.o.retries ?? 2) : 0)
    const sleep = this.o.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)))
    let last: CoinflowApiError | undefined
    for (let i = 0; i < attempts; i++) {
      const res = await this.f(`${this.base}${path}`, {
        method,
        headers,
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
        signal: AbortSignal.timeout(this.o.timeoutMs ?? 15_000),
      })
      const text = await res.text()
      if (res.ok) return (text ? JSON.parse(text) : {}) as T
      last = new CoinflowApiError(res.status, text.split(this.o.apiKey).join("[redacted]"), path)
      if (res.status !== 429 && res.status < 500) break
      const retryAfter = Number(res.headers.get("retry-after"))
      if (i < attempts - 1) await sleep(Math.min(Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : 500 * 2 ** i, 30_000))
    }
    throw last!
  }

  /**
   * POST /api/checkout/link. Retried on 429/5xx with the same idempotency key. The coinflow-skills
   * guides don't document idempotencyKey on this endpoint, so confirm in sandbox that a repeated key
   * returns the same checkout; the offline mock assumes it does. Either way a checkout link is not a
   * charge: only the link returned here is handed to the customer.
   */
  async createCheckoutLink(userId: string, args: CheckoutLinkArgs): Promise<{ link: string; idempotencyKey: string }> {
    if (!userId) throw new Error("createCheckoutLink: userId is required (x-coinflow-auth-user-id)")
    if (!/^[\x20-\x7e]+$/.test(userId)) throw new Error("createCheckoutLink: userId must be printable ASCII (it is sent as a header)")
    if (!Number.isInteger(args.subtotal?.cents) || args.subtotal.cents <= 0) throw new Error("createCheckoutLink: subtotal.cents must be a positive integer")
    const idempotencyKey = args.idempotencyKey ?? crypto.randomUUID()
    const r = await this.call<{ link: string }>("POST", "/api/checkout/link", { userId, body: { ...args, idempotencyKey }, idempotent: true })
    if (typeof r.link !== "string") throw new CoinflowApiError(200, JSON.stringify(r), "/api/checkout/link")
    return { link: r.link, idempotencyKey }
  }

  /** GET /api/merchant/payments/{paymentId} */
  getPayment(paymentId: string): Promise<Payment> {
    if (!/^[A-Za-z0-9-]{1,100}$/.test(paymentId)) throw new Error(`getPayment: invalid payment id ${JSON.stringify(paymentId)}`)
    return this.call<Payment>("GET", `/api/merchant/payments/${encodeURIComponent(paymentId)}`, { idempotent: true })
  }

  /** GET /api/merchant/balance */
  getBalance(): Promise<Record<string, unknown>> {
    return this.call("GET", "/api/merchant/balance", { idempotent: true })
  }
}

/**
 * One word for a payment's state, from the fields Get Payment By ID returns. Only card payments
 * carry cardInfo.status; ACH, PIX, SEPA and crypto payments read "pending" or "unknown" here, so
 * rely on the Settled webhook for those.
 */
export function paymentState(p: Payment): "settled" | "pending" | "failed" | "refunded" | "disputed" | "unknown" {
  const s = p.cardInfo?.status
  // Conservative: only SETTLED (or a won chargeback) counts as paid. AUTHORIZED and DEPOSITED
  // are earlier stages, and an agent shouldn't hand over goods on them.
  if (s === "SETTLED" || s === "CHARGEBACK_WON") return "settled"
  if (s === "AUTHORIZED" || s === "DEPOSITED") return "pending"
  if (s === "FAILED" || s === "VOIDED") return "failed"
  if (s === "REFUNDED") return "refunded"
  if (s === "CHARGEBACK" || s === "CHARGEBACK_LOST") return "disputed"
  if (p.error) return "failed"
  if (p.outstanding && p.outstanding.cents > 0) return "pending"
  return "unknown"
}
