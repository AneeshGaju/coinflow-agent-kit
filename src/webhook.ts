/**
 * Coinflow webhook verification.
 *
 * Coinflow signs each webhook with `Coinflow-Signature: t=<unix seconds>,v1=<hex>`, where v1 is
 * HMAC-SHA256(validation key, `${t}.${raw body}`) (docs.coinflow.cash, "Verifying webhook
 * signatures", and the coinflow-skills webhook-integration guide). This adds what the published
 * Node snippet leaves out:
 *
 *   - a timestamp window, so a captured webhook can't be replayed later (the snippet signs over t
 *     but never checks how old it is). This assumes each delivery attempt is signed afresh, as
 *     "t = when the signature was generated" suggests; if retries kept the first t, a 300 s window
 *     would refuse them, so confirm in sandbox before narrowing toleranceSec
 *   - a length-safe comparison: crypto.timingSafeEqual throws a RangeError when lengths differ, so
 *     the Node snippet turns a short v1 into an exception (a 500) instead of a rejection
 *   - several v1 values in one header (key rotation), duplicate or malformed parts, and a raw-body
 *     check that refuses an already-parsed object
 *   - a typed event and a deduplication key
 *
 * Parsing is deliberately byte-exact so src/webhook.ts and python/coinflow_webhook.py agree on every
 * input (test/review-attacks.test.ts runs both): only space and tab are trimmed around parts, t is
 * 1-12 ASCII digits and is signed exactly as it appears, the body must be valid UTF-8 and strict
 * JSON (no NaN/Infinity) nested at most 64 levels, and data must be a JSON object.
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto"

export const SIGNATURE_HEADER = "coinflow-signature"
export const DEFAULT_TOLERANCE_SEC = 300

export class WebhookError extends Error {
  constructor(
    public readonly code:
      | "missing_header"
      | "malformed_header"
      | "no_signature"
      | "bad_signature"
      | "stale"
      | "from_future"
      | "body_not_raw"
      | "body_not_json",
    message: string,
  ) {
    super(message)
    this.name = "WebhookError"
  }
}

export interface Money {
  cents: number
  currency: string
}

export interface CoinflowEvent<T = Record<string, unknown>> {
  eventType: string
  category: string
  created: string
  data: T & { id?: string; paymentId?: string; subtotal?: Money; total?: Money; customerId?: string; webhookInfo?: unknown }
}

export interface VerifyOptions {
  /** The raw request body exactly as received: a string or bytes. Never a parsed object. */
  rawBody: string | Uint8Array
  /** The Coinflow-Signature header value. */
  header: string | string[] | undefined | null
  /** One or more validation keys (several during rotation). */
  secret: string | string[]
  /** Accepted age of `t`, both directions. Default 300 seconds. */
  toleranceSec?: number
  /** Unix seconds. */
  now?: number
}

export interface VerifiedWebhook<T = Record<string, unknown>> {
  event: CoinflowEvent<T>
  timestamp: number
  /**
   * `${eventType}:${data.id ?? data.paymentId}`, the key Coinflow's docs suggest for deduplication.
   * Events with neither (KYC, some Withdraw events) use a hash of the raw body instead, so two
   * different id-less events aren't collapsed into one.
   */
  dedupeKey: string
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/

/** Optional whitespace in an HTTP field value is space and tab (RFC 9110 5.6.3); nothing else is trimmed. */
const trimOws = (s: string) => s.replace(/^[ \t]+|[ \t]+$/g, "")

function parseHeader(header: VerifyOptions["header"]): { t: number; tRaw: string; v1: string[] } {
  if (header === undefined || header === null || header === "") throw new WebhookError("missing_header", "Coinflow-Signature header is missing")
  if (Array.isArray(header)) {
    if (header.length !== 1) throw new WebhookError("malformed_header", "Coinflow-Signature header appears more than once")
    header = header[0]!
  }
  let tRaw: string | undefined
  const v1: string[] = []
  for (const raw of header.split(",")) {
    const part = trimOws(raw)
    const eq = part.indexOf("=")
    if (eq <= 0) throw new WebhookError("malformed_header", `header part "${part}" is not key=value`)
    const key = part.slice(0, eq)
    const value = part.slice(eq + 1)
    if (key === "t") {
      if (tRaw !== undefined) throw new WebhookError("malformed_header", "t appears more than once")
      if (!/^[0-9]{1,12}$/.test(value)) throw new WebhookError("malformed_header", "t is not a unix timestamp")
      tRaw = value
    } else if (key === "v1") {
      v1.push(value)
    }
    // Unknown schemes (v0, future versions) are ignored, as they are by other HMAC webhook schemes.
  }
  if (tRaw === undefined) throw new WebhookError("malformed_header", "t is missing")
  if (v1.length === 0) throw new WebhookError("no_signature", "no v1 signature in header")
  return { t: Number(tRaw), tRaw, v1 }
}

/** HMAC over `${t}.${body}` with t exactly as it appears in the header, as Coinflow's snippet does. */
function hmacRaw(secret: string, tRaw: string, body: Buffer): Buffer {
  return createHmac("sha256", secret).update(`${tRaw}.`).update(body).digest()
}

function hexEqual(candidateHex: string, expected: Buffer): boolean {
  if (!/^[0-9a-fA-F]{64}$/.test(candidateHex)) return false
  return timingSafeEqual(Buffer.from(candidateHex, "hex"), expected)
}

/** Verify a webhook and return the parsed event. Throws WebhookError on any failure. */
export function verifyCoinflowWebhook<T = Record<string, unknown>>(o: VerifyOptions): VerifiedWebhook<T> {
  if (typeof o.rawBody !== "string" && !(o.rawBody instanceof Uint8Array))
    throw new WebhookError("body_not_raw", "pass the raw body (string or bytes), not a parsed object: re-serialized JSON won't match the signature")
  if (typeof o.rawBody === "string" && LONE_SURROGATE.test(o.rawBody))
    throw new WebhookError("body_not_raw", "the string body has unpaired surrogates, so it isn't the bytes Coinflow sent: pass the raw bytes")
  const body = typeof o.rawBody === "string" ? Buffer.from(o.rawBody, "utf8") : Buffer.from(o.rawBody)
  const { t, tRaw, v1 } = parseHeader(o.header)

  const secrets = (Array.isArray(o.secret) ? o.secret : [o.secret]).filter((s) => s.length > 0)
  if (secrets.length === 0) throw new Error("verifyCoinflowWebhook: no validation key configured")
  const ok = secrets.some((s) => {
    const expected = hmacRaw(s, tRaw, body)
    // Compare every candidate so timing doesn't reveal which one matched.
    return v1.map((c) => hexEqual(c, expected)).some(Boolean)
  })
  if (!ok) throw new WebhookError("bad_signature", "signature does not match")

  // Check time only after the signature: an unsigned header tells us nothing about when it was sent.
  const now = o.now ?? Math.floor(Date.now() / 1000)
  const tol = o.toleranceSec ?? DEFAULT_TOLERANCE_SEC
  if (t < now - tol) throw new WebhookError("stale", `signed ${now - t}s ago, more than the ${tol}s window`)
  if (t > now + tol) throw new WebhookError("from_future", `signed ${t - now}s in the future`)

  if (nestingDepth(body) > MAX_JSON_DEPTH) throw new WebhookError("body_not_json", `body nests deeper than ${MAX_JSON_DEPTH} levels`)
  let event: CoinflowEvent<T>
  try {
    // fatal: invalid UTF-8 is refused rather than replaced with U+FFFD (Python's decode refuses it too).
    event = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body)) as CoinflowEvent<T>
  } catch {
    throw new WebhookError("body_not_json", "body is not UTF-8 JSON")
  }
  const isObject = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x)
  if (!isObject(event) || typeof event.eventType !== "string" || !isObject(event.data))
    throw new WebhookError("body_not_json", "body is not a Coinflow event")
  return { event, timestamp: t, dedupeKey: dedupeKeyFor(event, body) }
}

/**
 * Coinflow's events nest a few levels deep. A cap keeps the two verifiers in step: Python's json
 * raises RecursionError near 1,000 levels, while V8's JSON.parse goes much deeper.
 */
const MAX_JSON_DEPTH = 64

function nestingDepth(body: Uint8Array): number {
  let depth = 0
  let max = 0
  let inString = false
  let escaped = false
  for (const b of body) {
    if (inString) {
      if (escaped) escaped = false
      else if (b === 0x5c) escaped = true
      else if (b === 0x22) inString = false
    } else if (b === 0x22) inString = true
    else if (b === 0x7b || b === 0x5b) max = Math.max(max, ++depth)
    else if (b === 0x7d || b === 0x5d) depth--
  }
  return max
}

/** The deduplication key for a verified event; see VerifiedWebhook.dedupeKey. */
export function dedupeKeyFor(event: CoinflowEvent<unknown>, rawBody: string | Uint8Array): string {
  const id = event.data.id ?? event.data.paymentId
  if (typeof id === "string" && id !== "") return `${event.eventType}:${id}`
  return `${event.eventType}:sha256:${createHash("sha256").update(rawBody).digest("hex")}`
}

/** Sign a body the way Coinflow does. For tests, mocks and replaying fixtures. */
export function signCoinflowWebhook(rawBody: string, secret: string, t = Math.floor(Date.now() / 1000)): string {
  return `t=${t},v1=${hmacRaw(secret, String(t), Buffer.from(rawBody, "utf8")).toString("hex")}`
}

/**
 * Deduplication: Coinflow retries until it gets a 200, for up to 36 hours, and may deliver an event
 * more than once. `seen` must be atomic in production (Redis SET NX, a unique index).
 */
export interface DedupeStore {
  /** Atomically mark the key; false if it was already marked. */
  firstTime(key: string): Promise<boolean>
  /** Unmark, so a delivery whose handler failed is processed when Coinflow retries. */
  forget(key: string): Promise<void>
}
export class MemoryDedupeStore implements DedupeStore {
  private keys = new Set<string>()
  async firstTime(key: string) {
    if (this.keys.has(key)) return false
    this.keys.add(key)
    return true
  }
  async forget(key: string) {
    this.keys.delete(key)
  }
}

/**
 * A Web-standard handler (works with Hono, Next.js route handlers, Bun, Deno, Workers):
 * reads the raw body itself, so a JSON body parser can't break the signature.
 */
export function coinflowWebhookHandler(opts: {
  secret: string | string[]
  onEvent: (e: CoinflowEvent) => void | Promise<void>
  dedupe?: DedupeStore
  toleranceSec?: number
  now?: () => number
}): (req: Request) => Promise<Response> {
  const dedupe = opts.dedupe ?? new MemoryDedupeStore()
  return async (req) => {
    let v: VerifiedWebhook
    try {
      v = verifyCoinflowWebhook({
        rawBody: new Uint8Array(await req.arrayBuffer()),
        header: req.headers.get(SIGNATURE_HEADER),
        secret: opts.secret,
        toleranceSec: opts.toleranceSec,
        now: opts.now?.(),
      })
    } catch (e) {
      if (e instanceof WebhookError) return new Response(JSON.stringify({ error: e.code }), { status: 401, headers: { "content-type": "application/json" } })
      throw e
    }
    // A duplicate gets a 200 so Coinflow stops retrying, but isn't handled twice. If the handler
    // fails, the key is released and a 500 asks Coinflow to retry.
    if (await dedupe.firstTime(v.dedupeKey)) {
      try {
        await opts.onEvent(v.event)
      } catch (e) {
        await dedupe.forget(v.dedupeKey)
        return new Response(JSON.stringify({ error: "handler_failed" }), { status: 500, headers: { "content-type": "application/json" } })
      }
    }
    return new Response("ok", { status: 200 })
  }
}
