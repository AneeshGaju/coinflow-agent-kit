/** Writes vectors/webhook-vectors.json: shared by the TypeScript and Python test suites. */
import { createHmac } from "node:crypto"
import { writeFileSync } from "node:fs"

const SECRET = "whsec_test_validation_key_0001"
const OTHER = "whsec_test_validation_key_0002"
const NOW = 1781035200
const body = JSON.stringify({
  eventType: "Settled",
  category: "Purchase",
  created: "2026-06-09T20:00:00.000Z",
  data: { id: "78f9be3f-691f-4f8c-82f7-c70221b006e7", subtotal: { cents: 2500, currency: "USD" }, total: { cents: 2546, currency: "USD" }, merchantId: "testtest", customerId: "user-42", webhookInfo: { orderId: "ord_1" } },
})
const sig = (b: string, t: number | string, s = SECRET) => createHmac("sha256", s).update(`${t}.${b}`).digest("hex")
const good = sig(body, NOW)

const cases = [
  { name: "valid", header: `t=${NOW},v1=${good}`, body, expect: "ok" },
  { name: "valid_spaces_after_commas", header: `t=${NOW}, v1=${good}`, body, expect: "ok" },
  { name: "valid_second_of_two_signatures", header: `t=${NOW},v1=${"0".repeat(64)},v1=${good}`, body, expect: "ok" },
  { name: "valid_unknown_scheme_ignored", header: `t=${NOW},v0=abc,v1=${good}`, body, expect: "ok" },
  { name: "valid_uppercase_hex", header: `t=${NOW},v1=${good.toUpperCase()}`, body, expect: "ok" },
  { name: "valid_at_tolerance_edge", header: `t=${NOW - 300},v1=${sig(body, NOW - 300)}`, body, expect: "ok" },
  { name: "valid_rotated_key", header: `t=${NOW},v1=${sig(body, NOW, OTHER)}`, body, secrets: [SECRET, OTHER], expect: "ok" },
  { name: "tampered_body_amount", header: `t=${NOW},v1=${good}`, body: body.replace('"cents":2500', '"cents":250000'), expect: "bad_signature" },
  { name: "reserialized_body", header: `t=${NOW},v1=${good}`, body: JSON.stringify(JSON.parse(body), null, 2), expect: "bad_signature" },
  { name: "wrong_secret", header: `t=${NOW},v1=${sig(body, NOW, OTHER)}`, body, expect: "bad_signature" },
  { name: "timestamp_swapped", header: `t=${NOW + 1},v1=${good}`, body, expect: "bad_signature" },
  { name: "short_signature", header: `t=${NOW},v1=abc123`, body, expect: "bad_signature" },
  { name: "non_hex_signature", header: `t=${NOW},v1=${"z".repeat(64)}`, body, expect: "bad_signature" },
  { name: "stale_replay", header: `t=${NOW - 301},v1=${sig(body, NOW - 301)}`, body, expect: "stale" },
  { name: "replay_one_day_later", header: `t=${NOW - 86400},v1=${sig(body, NOW - 86400)}`, body, expect: "stale" },
  { name: "from_future", header: `t=${NOW + 301},v1=${sig(body, NOW + 301)}`, body, expect: "from_future" },
  { name: "missing_header", header: "", body, expect: "missing_header" },
  { name: "no_v1", header: `t=${NOW}`, body, expect: "no_signature" },
  { name: "no_t", header: `v1=${good}`, body, expect: "malformed_header" },
  { name: "duplicate_t", header: `t=${NOW},t=${NOW},v1=${good}`, body, expect: "malformed_header" },
  { name: "t_not_number", header: `t=yesterday,v1=${good}`, body, expect: "malformed_header" },
  { name: "part_without_equals", header: `t=${NOW},${good}`, body, expect: "malformed_header" },
  // Inputs on which the two verifiers once disagreed (see test/review-attacks.test.ts).
  { name: "bom_before_t", header: `\ufefft=${NOW},v1=${good}`, body, expect: "malformed_header" },
  { name: "nel_after_v1", header: `t=${NOW},v1=${good}\u0085`, body, expect: "bad_signature" },
  { name: "no_break_space_before_v1", header: `t=${NOW},\u00a0v1=${good}`, body, expect: "no_signature" },
  { name: "tab_before_v1", header: `t=${NOW},\tv1=${good}`, body, expect: "ok" },
  { name: "t_arabic_indic_digits", header: `t=${String(NOW).replace(/\d/g, (d) => String.fromCharCode(0x0660 + Number(d)))},v1=${good}`, body, expect: "malformed_header" },
  { name: "t_leading_zeros_signature_over_normalized_t", header: `t=00${NOW},v1=${good}`, body, expect: "bad_signature" },
  { name: "t_leading_zeros_signed_as_sent", header: `t=00${NOW},v1=${sig(body, `00${NOW}`)}`, body, expect: "ok" },
]
writeFileSync(
  new URL("../vectors/webhook-vectors.json", import.meta.url),
  JSON.stringify({ description: "Coinflow-Signature verification vectors (unofficial)", secret: SECRET, now: NOW, toleranceSec: 300, cases }, null, 2) + "\n",
)
console.log(`wrote ${cases.length} cases`)
