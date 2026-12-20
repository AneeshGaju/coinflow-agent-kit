import { describe, expect, it } from "vitest"
import { createHmac, timingSafeEqual } from "node:crypto"
import { readFileSync } from "node:fs"
import { coinflowWebhookHandler, signCoinflowWebhook, verifyCoinflowWebhook, WebhookError, type CoinflowEvent } from "../src/webhook.js"

const V = JSON.parse(readFileSync(new URL("../vectors/webhook-vectors.json", import.meta.url), "utf8"))
const code = (f: () => unknown) => {
  try {
    f()
    return "ok"
  } catch (e) {
    if (e instanceof WebhookError) return e.code
    throw e
  }
}

describe("shared vectors", () => {
  for (const c of V.cases)
    it(c.name, () => {
      expect(code(() => verifyCoinflowWebhook({ rawBody: c.body, header: c.header, secret: c.secrets ?? V.secret, toleranceSec: V.toleranceSec, now: V.now }))).toBe(c.expect)
    })
})

describe("verifyCoinflowWebhook", () => {
  const c = V.cases[0]
  it("returns the event and the dedupe key", () => {
    const v = verifyCoinflowWebhook({ rawBody: c.body, header: c.header, secret: V.secret, now: V.now })
    expect(v.event.eventType).toBe("Settled")
    expect(v.dedupeKey).toBe("Settled:78f9be3f-691f-4f8c-82f7-c70221b006e7")
  })
  it("accepts bytes and refuses a parsed object", () => {
    expect(code(() => verifyCoinflowWebhook({ rawBody: new TextEncoder().encode(c.body), header: c.header, secret: V.secret, now: V.now }))).toBe("ok")
    expect(code(() => verifyCoinflowWebhook({ rawBody: JSON.parse(c.body), header: c.header, secret: V.secret, now: V.now }))).toBe("body_not_raw")
  })
  it("refuses a header sent twice", () => {
    expect(code(() => verifyCoinflowWebhook({ rawBody: c.body, header: [c.header, c.header], secret: V.secret, now: V.now }))).toBe("malformed_header")
  })
  it("round-trips with signCoinflowWebhook", () => {
    expect(code(() => verifyCoinflowWebhook({ rawBody: c.body, header: signCoinflowWebhook(c.body, "k", V.now), secret: "k", now: V.now }))).toBe("ok")
  })
  it("matches the scheme in Coinflow's docs: hex HMAC-SHA256 of `${t}.${body}`", () => {
    const docs = createHmac("sha256", V.secret).update(`${V.now}.${c.body}`).digest("hex")
    expect(c.header).toBe(`t=${V.now},v1=${docs}`)
  })
})

describe("the published snippet, for comparison", () => {
  // Copied from docs.coinflow.cash "Verifying webhook signatures" (retrieved Dec 20, 2026); the same
  // code is in coinflow-skills webhook-integration/SKILL.md. Its Express example does use
  // express.raw(), so the raw-body part of the docs is right; the gaps are the two below.
  function docsVerify({ signatureHeader, payload, secret }: { signatureHeader: string; payload: string; secret: string }): boolean {
    const parts = signatureHeader.split(",")
    let timestamp: string | undefined
    let signature: string | undefined
    for (const part of parts) {
      const [key, value] = part.split("=", 2)
      if (key === "t") timestamp = value
      else if (key === "v1") signature = value
    }
    if (!timestamp || !signature) throw new Error("Invalid Coinflow-Signature header")
    const expected = createHmac("sha256", secret).update(`${timestamp}.${payload}`).digest("hex")
    return timingSafeEqual(Buffer.from(signature), Buffer.from(expected))
  }
  const day = V.cases.find((x: { name: string }) => x.name === "replay_one_day_later")
  it("accepts a webhook replayed a day later: t is signed over but its age is never checked", () => {
    expect(docsVerify({ signatureHeader: day.header, payload: day.body, secret: V.secret })).toBe(true)
  })
  it("throws a RangeError on a short signature instead of returning false", () => {
    let err: unknown
    try {
      docsVerify({ signatureHeader: `t=${V.now},v1=abc`, payload: V.cases[0].body, secret: V.secret })
    } catch (e) {
      err = e
    }
    expect((err as { code?: string }).code).toBe("ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH")
  })
})

describe("coinflowWebhookHandler", () => {
  const c = V.cases[0]
  const post = (h: (r: Request) => Promise<Response>, header = c.header, body = c.body) =>
    h(new Request("https://merchant.example/coinflow", { method: "POST", headers: { "Coinflow-Signature": header, "content-type": "application/json" }, body }))

  it("verifies, handles once, and answers duplicates with 200", async () => {
    const seen: CoinflowEvent[] = []
    const h = coinflowWebhookHandler({ secret: V.secret, onEvent: (e) => void seen.push(e), now: () => V.now })
    expect((await post(h)).status).toBe(200)
    expect((await post(h)).status).toBe(200)
    expect(seen).toHaveLength(1)
  })
  it("answers 401 to a bad signature and does not call the handler", async () => {
    let called = false
    const h = coinflowWebhookHandler({ secret: V.secret, onEvent: () => void (called = true), now: () => V.now })
    const r = await post(h, `t=${V.now},v1=abc`)
    expect(r.status).toBe(401)
    expect(await r.json()).toEqual({ error: "bad_signature" })
    expect(called).toBe(false)
  })
  it("releases the dedupe key when the handler fails, so Coinflow's retry is processed", async () => {
    let n = 0
    const h = coinflowWebhookHandler({ secret: V.secret, onEvent: () => { if (++n === 1) throw new Error("db down") }, now: () => V.now })
    expect((await post(h)).status).toBe(500)
    expect((await post(h)).status).toBe(200)
    expect(n).toBe(2)
  })
})
