"""Review attacks on the Python verifier: inputs where it used to accept what TypeScript refuses, or crash."""
import hashlib
import hmac
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from coinflow_webhook import WebhookError, dedupe_key, verify_coinflow_webhook  # noqa: E402

SECRET = "whsec_review"
NOW = 1_800_000_000


def sign(body: bytes, t: str = str(NOW)) -> str:
    return f"t={t},v1=" + hmac.new(SECRET.encode(), t.encode() + b"." + body, hashlib.sha256).hexdigest()


def code(body, header) -> str:
    try:
        verify_coinflow_webhook(body, header, SECRET, now=NOW)
        return "ok"
    except WebhookError as e:
        return e.code


BODY = b'{"eventType":"Settled","category":"Purchase","created":"x","data":{"id":"p1"}}'


class HeaderParsing(unittest.TestCase):
    def test_unicode_digits_in_t_refused(self):
        arabic = "".join(chr(0x0660 + int(d)) for d in str(NOW))
        self.assertEqual(code(BODY, sign(BODY).replace(f"t={NOW}", f"t={arabic}")), "malformed_header")

    def test_only_space_and_tab_trimmed(self):
        good = sign(BODY)
        self.assertEqual(code(BODY, good.replace(",", ",\t ")), "ok")
        self.assertEqual(code(BODY, good + "\x85"), "bad_signature")
        self.assertEqual(code(BODY, good.replace(",", ",\x1c")), "no_signature")
        self.assertEqual(code(BODY, "\ufeff" + good), "malformed_header")

    def test_t_signed_as_sent(self):
        self.assertEqual(code(BODY, sign(BODY, "00" + str(NOW))), "ok")
        self.assertEqual(code(BODY, sign(BODY).replace("t=", "t=00")), "bad_signature")

    def test_header_list_like_typescript(self):
        self.assertEqual(code(BODY, [sign(BODY)]), "ok")
        self.assertEqual(code(BODY, [sign(BODY), sign(BODY)]), "malformed_header")


class BodyParsing(unittest.TestCase):
    def test_lone_surrogate_str_is_a_rejection_not_a_crash(self):
        self.assertEqual(code('{"eventType":"Settled","data":{"id":"\ud800"}}', sign(BODY)), "body_not_raw")

    def test_nan_infinity_refused_like_json_parse(self):
        for lit in (b"NaN", b"Infinity", b"-Infinity"):
            body = b'{"eventType":"Settled","data":{"x":' + lit + b"}}"
            self.assertEqual(code(body, sign(body)), "body_not_json")

    def test_deep_nesting_is_a_rejection_not_a_crash(self):
        body = b'{"eventType":"Settled","data":{"x":' + b"[" * 100_000 + b"]" * 100_000 + b"}}"
        self.assertEqual(code(body, sign(body)), "body_not_json")


class Dedupe(unittest.TestCase):
    def test_id_less_events_get_distinct_keys(self):
        a = b'{"eventType":"KYC Success","data":{"email":"a@example.com"}}'
        b = b'{"eventType":"KYC Success","data":{"email":"b@example.com"}}'
        ka = dedupe_key(verify_coinflow_webhook(a, sign(a), SECRET, now=NOW), a)
        kb = dedupe_key(verify_coinflow_webhook(b, sign(b), SECRET, now=NOW), b)
        self.assertNotEqual(ka, kb)
        with self.assertRaises(ValueError):
            dedupe_key({"eventType": "KYC Success", "data": {}})


if __name__ == "__main__":
    unittest.main()
