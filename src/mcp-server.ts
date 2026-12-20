/**
 * An MCP server that lets an agent take payments through Coinflow, safely:
 *
 *   create_checkout_link  make a hosted checkout for a customer (per-charge and daily caps,
 *                         idempotency key per order, sandbox unless production is switched on)
 *   get_payment_status    "settled", "pending", ... from verified webhooks first, then the API
 *   list_recent_payments  what this server created, with state
 *   spending_status       how much of today's cap is used
 *
 * The API key and the webhook secret stay in this process. The agent can't raise its own caps:
 * they're set by the operator in config, not by tool arguments.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js"
import { z } from "zod"
import { CoinflowApiError, CoinflowClient, paymentState, type Money } from "./client.js"
import { coinflowWebhookHandler, type CoinflowEvent, type DedupeStore } from "./webhook.js"

export interface Caps {
  /** Largest single checkout, in the currency's minor units ("cents"). Applies to every enabled currency. */
  perChargeCents: number
  /**
   * Total of checkouts created per rolling 24 hours, in minor units, counted per currency: with
   * USD and EUR enabled the agent can create up to this much in each. Enable one currency for a
   * single overall budget.
   */
  dailyCents: number
  /** ISO 4217 codes; case doesn't matter. */
  currencies: string[]
}

export interface AgentKitOptions {
  client: CoinflowClient
  caps: Caps
  /** Production needs this explicitly; a sandbox key is the default. */
  allowProduction?: boolean
  webhookSecret?: string | string[]
  /**
   * Your Coinflow merchant id. When set, webhooks whose data.merchantId differs are ignored, so a
   * handler that holds several validation keys (rotation, sandbox and prod) can't apply one
   * merchant's Settled event to another's order.
   */
  merchantId?: string
  /**
   * Reads a payment id out of a checkout link, if your links carry one. Coinflow's documented
   * response is `{ link }` with no payment id, so by default there is none and the id arrives with
   * the Settled webhook. The offline mock passes `mock.paymentIdFromLink`.
   */
  paymentIdFromLink?: (link: string) => string | undefined
  dedupe?: DedupeStore
  now?: () => number
}

export type PaymentStateWord = "open" | "settled" | "pending" | "failed" | "refunded" | "disputed" | "unknown"

interface Created {
  paymentId?: string
  orderId: string
  customerId: string
  amount: Money
  link: string
  createdAt: number
  idempotencyKey: string
  state: PaymentStateWord
  /** Where `state` came from. Webhook states are final until another verified webhook changes them. */
  source: "local" | "webhook" | "api"
  /** Why a verified event for this order was not applied (amount, customer or payment id differ). */
  anomaly?: string
}

/** Printable ASCII, no spaces: what can go in the x-coinflow-auth-user-id header without surprises. */
const CUSTOMER_ID = /^[\x21-\x7e]{1,100}$/
/** Anything but control characters. */
const ORDER_ID = /^[^\x00-\x1f\x7f]{1,100}$/

const isPositiveSafeInt = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n > 0
const sameMoney = (a: unknown, b: Money) =>
  typeof a === "object" && a !== null && (a as Money).cents === b.cents && String((a as Money).currency).toUpperCase() === b.currency

/** The state the server keeps: checkouts it created and events Coinflow confirmed. */
export class AgentKit {
  readonly created: Created[] = []
  private readonly byOrder = new Map<string, Created>()
  private readonly inFlight = new Map<string, Promise<Created>>()
  private readonly now: () => number
  private readonly currencies: string[]

  constructor(readonly o: AgentKitOptions) {
    if (o.client.env === "prod" && !o.allowProduction) throw new Error("AgentKit: production is off. Set allowProduction to take real payments.")
    const { perChargeCents, dailyCents, currencies } = o.caps
    // A NaN cap (a typo in an env var) would make every `amount > cap` comparison false: no cap at all.
    if (!isPositiveSafeInt(perChargeCents) || !isPositiveSafeInt(dailyCents))
      throw new Error("AgentKit: caps.perChargeCents and caps.dailyCents must be positive whole numbers of cents")
    this.currencies = (currencies ?? []).map((c) => c.trim().toUpperCase()).filter((c) => /^[A-Z]{3}$/.test(c))
    if (this.currencies.length === 0 || this.currencies.length !== currencies.length)
      throw new Error("AgentKit: caps.currencies must list one or more three-letter currency codes")
    this.now = o.now ?? (() => Math.floor(Date.now() / 1000))
  }

  get enabledCurrencies(): readonly string[] {
    return this.currencies
  }

  spentToday(currency: string): number {
    const since = this.now() - 86_400
    const cur = currency.toUpperCase()
    return this.created.filter((c) => c.createdAt > since && c.amount.currency === cur).reduce((a, c) => a + c.amount.cents, 0)
  }

  async createCheckout(input: { customerId: string; orderId: string; amountCents: number; currency: string; description: string; email?: string }): Promise<Created> {
    const { caps } = this.o
    if (!isPositiveSafeInt(input.amountCents)) throw new KitRefusal("amount must be a positive whole number of cents")
    if (typeof input.customerId !== "string" || !CUSTOMER_ID.test(input.customerId)) throw new KitRefusal("customerId must be 1-100 printable ASCII characters with no spaces")
    if (typeof input.orderId !== "string" || !ORDER_ID.test(input.orderId)) throw new KitRefusal("orderId must be 1-100 characters with no control characters")
    const currency = String(input.currency).toUpperCase()
    if (!this.currencies.includes(currency)) throw new KitRefusal(`currency ${currency} is not enabled`)

    // Same order twice returns the same checkout: an agent retrying can't double-charge. A call that
    // arrives while the first is still talking to Coinflow waits for it instead of returning a blank link.
    // Nothing below the loop awaits until inFlight is set, so the cap check and the reservation are atomic.
    for (;;) {
      const prior = this.byOrder.get(input.orderId)
      if (prior) {
        if (prior.amount.cents !== input.amountCents || prior.amount.currency !== currency || prior.customerId !== input.customerId)
          throw new KitRefusal(`order ${input.orderId} already has a checkout for a different amount or customer`)
        return prior
      }
      const pending = this.inFlight.get(input.orderId)
      if (!pending) break
      await pending.catch(() => undefined)
    }
    if (input.amountCents > caps.perChargeCents) throw new KitRefusal(`${fmt(input.amountCents, currency)} is over the per-charge cap of ${fmt(caps.perChargeCents, currency)}`)
    const used = this.spentToday(currency)
    if (used + input.amountCents > caps.dailyCents)
      throw new KitRefusal(`today's checkouts would reach ${fmt(used + input.amountCents, currency)}, over the daily cap of ${fmt(caps.dailyCents, currency)}`)

    // Reserve before the network call so two concurrent requests can't both use the last of the cap.
    const entry: Created = {
      orderId: input.orderId,
      customerId: input.customerId,
      amount: { cents: input.amountCents, currency },
      link: "",
      createdAt: this.now(),
      idempotencyKey: `order-${input.orderId}`,
      state: "open",
      source: "local",
    }
    this.created.push(entry)
    const work = (async () => {
      try {
        const r = await this.o.client.createCheckoutLink(input.customerId, {
          subtotal: entry.amount,
          email: input.email,
          settlementType: "USDC",
          chargebackProtectionData: [{ productName: input.description.slice(0, 100), productType: "inGameProduct", quantity: 1 }],
          webhookInfo: { orderId: input.orderId },
          idempotencyKey: entry.idempotencyKey,
          expiresIn: { hours: 24 },
        })
        entry.link = r.link
        entry.paymentId = this.o.paymentIdFromLink?.(r.link)
        this.byOrder.set(input.orderId, entry)
        return entry
      } catch (e) {
        this.created.splice(this.created.indexOf(entry), 1)
        throw e
      } finally {
        this.inFlight.delete(input.orderId)
      }
    })()
    this.inFlight.set(input.orderId, work)
    return work
  }

  /**
   * Record a verified webhook. A Settled event marks an order paid only if it is for this merchant,
   * for a checkout this server created (by payment id, or by webhookInfo.orderId while the payment
   * id is still unknown), for exactly the checkout's subtotal and currency, and from the checkout's
   * customer. webhookInfo alone proves nothing: whoever starts a checkout chooses it.
   */
  onEvent(e: CoinflowEvent) {
    const d = e.data as Record<string, unknown>
    if (this.o.merchantId !== undefined && d.merchantId !== undefined && d.merchantId !== this.o.merchantId) return
    const str = (x: unknown) => (typeof x === "string" && x !== "" ? x : undefined)
    const byPayment = (...ids: (string | undefined)[]) => this.created.find((c) => c.paymentId !== undefined && ids.includes(c.paymentId))

    if (e.eventType === "Settled") {
      // Settled carries merchantId; with merchantId configured, a Settled without one isn't trusted.
      if (this.o.merchantId !== undefined && d.merchantId !== this.o.merchantId) return
      const id = str(d.id)
      if (!id) return
      const orderId = str((d.webhookInfo as { orderId?: unknown } | undefined)?.orderId)
      const c = byPayment(id) ?? (orderId !== undefined ? this.created.find((x) => x.orderId === orderId && x.paymentId === undefined && x.link !== "") : undefined)
      if (!c) return
      const customer = str(d.rawCustomerId) ?? str(d.customerId)
      const problem = !sameMoney(d.subtotal, c.amount)
        ? `Settled subtotal ${JSON.stringify(d.subtotal)} is not the checkout's ${fmt(c.amount.cents, c.amount.currency)}`
        : customer !== c.customerId
          ? `Settled customer ${JSON.stringify(customer)} is not the checkout's customer`
          : undefined
      if (problem) {
        c.anomaly = `${problem} (payment ${id}); not marked settled`
        return
      }
      Object.assign(c, { state: "settled", source: "webhook", paymentId: id, anomaly: undefined } satisfies Partial<Created>)
      return
    }
    // Refund: data.paymentId is the purchase, data.id the refund (match either). Chargebacks carry the payment id in data.id.
    const later: Record<string, PaymentStateWord> = {
      Refund: "refunded",
      "Card Payment Chargeback Opened": "disputed",
      "Card Payment Chargeback Lost": "disputed",
    }
    const c = byPayment(str(d.paymentId), str(d.id))
    if (!c) return
    if (later[e.eventType]) Object.assign(c, { state: later[e.eventType], source: "webhook" } satisfies Partial<Created>)
    else if (e.eventType === "Card Payment Chargeback Won" && c.state === "disputed") Object.assign(c, { state: "settled", source: "webhook" } satisfies Partial<Created>)
  }

  async status(paymentId: string): Promise<{ state: PaymentStateWord; source: Created["source"]; amount?: Money; anomaly?: string }> {
    const c = this.created.find((x) => x.paymentId === paymentId)
    if (!c) throw new KitRefusal(`payment ${paymentId} was not created by this server`)
    if (c.source === "webhook") return { state: c.state, source: "webhook", amount: c.amount, anomaly: c.anomaly }
    const p = await this.o.client.getPayment(paymentId)
    let state = paymentState(p)
    if (state === "settled" && !sameMoney(p.totals?.subtotal, c.amount)) {
      c.anomaly = `Coinflow reports subtotal ${JSON.stringify(p.totals?.subtotal)}, not the checkout's ${fmt(c.amount.cents, c.amount.currency)}`
      state = "unknown"
    }
    Object.assign(c, { state, source: "api" } satisfies Partial<Created>)
    return { state, source: "api", amount: c.amount, anomaly: c.anomaly }
  }

  /**
   * Status by order id. Coinflow's checkout link response carries no payment id, so for real links
   * the id arrives with the Settled webhook (matched through webhookInfo.orderId); until then the
   * order reads "open".
   */
  async statusByOrder(orderId: string): Promise<{ state: PaymentStateWord; source: Created["source"]; amount?: Money; paymentId?: string; anomaly?: string }> {
    const c = this.byOrder.get(orderId)
    if (!c) throw new KitRefusal(`no checkout for order ${orderId}`)
    if (c.source === "webhook" || !c.paymentId) return { state: c.state, source: c.source, amount: c.amount, paymentId: c.paymentId, anomaly: c.anomaly }
    return { ...(await this.status(c.paymentId)), paymentId: c.paymentId }
  }

  /** The webhook endpoint for this kit. Mount it at the URL you register in Coinflow's dashboard. */
  webhookHandler() {
    if (!this.o.webhookSecret) throw new Error("AgentKit: webhookSecret is required for the webhook handler")
    return coinflowWebhookHandler({ secret: this.o.webhookSecret, dedupe: this.o.dedupe, onEvent: (e) => this.onEvent(e), now: this.o.now })
  }
}

export class KitRefusal extends Error {
  constructor(message: string) {
    super(message)
    this.name = "KitRefusal"
  }
}

const fmt = (cents: number, cur: string) => `${(cents / 100).toFixed(2)} ${cur}`

export function createAgentServer(kit: AgentKit): McpServer {
  const server = new McpServer({ name: "coinflow-agent-kit", version: "0.1.0" })
  const text = (s: string, isError = false) => ({ content: [{ type: "text" as const, text: s }], isError })
  const guard = async (f: () => Promise<string>) => {
    try {
      return text(await f())
    } catch (e) {
      if (e instanceof KitRefusal) return text(`Refused: ${e.message}`, true)
      if (e instanceof CoinflowApiError) return text(`Coinflow returned ${e.status}. Nothing was charged.`, true)
      // Anything else (network failure, timeout, a bug) gets a fixed message: error text can carry
      // request details, and this goes to a model. A checkout call can be retried with the same orderId.
      return text("Unexpected error talking to Coinflow; nothing was charged. Retrying with the same orderId is safe.", true)
    }
  }

  server.registerTool(
    "create_checkout_link",
    {
      description: "Create a Coinflow checkout link for a customer to pay. The customer pays on Coinflow's page; nothing is charged by this call.",
      inputSchema: {
        customerId: z.string().min(1).max(100),
        orderId: z.string().min(1).max(100).describe("Your order id. The same id always returns the same checkout."),
        amountCents: z.number().int().positive(),
        currency: z.string().length(3).default("USD").describe("ISO 4217 code, e.g. USD"),
        description: z.string().min(1).max(200),
        email: z.string().email().optional(),
      },
    },
    (a) =>
      guard(async () => {
        const c = await kit.createCheckout({ ...a, currency: a.currency.toUpperCase() })
        return `Checkout for ${fmt(c.amount.cents, c.amount.currency)} (order ${c.orderId}): ${c.link}${c.paymentId ? `\npaymentId: ${c.paymentId}` : ""}`
      }),
  )
  server.registerTool(
    "get_payment_status",
    {
      description: "Whether a payment this server created has settled, by order id or payment id. Only 'settled' means the money arrived; a later refund or chargeback changes it.",
      inputSchema: { orderId: z.string().min(1).max(100).optional(), paymentId: z.string().min(1).max(100).optional() },
    },
    ({ orderId, paymentId }) =>
      guard(async () => {
        if (!orderId && !paymentId) throw new KitRefusal("give an orderId or a paymentId")
        const s = orderId ? await kit.statusByOrder(orderId) : await kit.status(paymentId!)
        const from = s.source === "webhook" ? "a verified Coinflow webhook" : s.source === "api" ? "the Coinflow API" : "this server (no payment yet)"
        const warn = s.anomaly ? `\nWarning: ${s.anomaly}. Treat as not paid.` : ""
        return `${orderId ? `order ${orderId}` : paymentId}: ${s.state}${s.amount ? ` (${fmt(s.amount.cents, s.amount.currency)})` : ""}, from ${from}${warn}`
      }),
  )
  server.registerTool("list_recent_payments", { description: "Checkouts this server created in the last 24 hours." }, () =>
    guard(async () => {
      const since = (kit.o.now?.() ?? Math.floor(Date.now() / 1000)) - 86_400
      const rows = kit.created.filter((c) => c.createdAt > since)
      return rows.length ? rows.map((c) => `${c.orderId}  ${fmt(c.amount.cents, c.amount.currency)}  ${c.state}  ${c.customerId}`).join("\n") : "No checkouts in the last 24 hours."
    }),
  )
  server.registerTool("spending_status", { description: "How much of today's checkout cap is used." }, () =>
    guard(async () =>
      kit.enabledCurrencies.map((cur) => `${cur}: ${fmt(kit.spentToday(cur), cur)} of ${fmt(kit.o.caps.dailyCents, cur)} today; max ${fmt(kit.o.caps.perChargeCents, cur)} per charge`).join("\n"),
    ),
  )
  return server
}
