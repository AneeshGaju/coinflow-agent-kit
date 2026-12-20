import json
import os
import unittest

from coinflow_webhook import WebhookError, dedupe_key, verify_coinflow_webhook

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "..", "vectors", "webhook-vectors.json")) as f:
    V = json.load(f)


class Vectors(unittest.TestCase):
    def test_every_vector(self):
        for c in V["cases"]:
            with self.subTest(c["name"]):
                kwargs = dict(raw_body=c["body"], header=c["header"], secret=c.get("secrets", V["secret"]), tolerance_sec=V["toleranceSec"], now=V["now"])
                if c["expect"] == "ok":
                    event = verify_coinflow_webhook(**kwargs)
                    self.assertEqual(event["eventType"], "Settled")
                else:
                    with self.assertRaises(WebhookError) as ctx:
                        verify_coinflow_webhook(**kwargs)
                    self.assertEqual(ctx.exception.code, c["expect"])

    def test_bytes_body_and_dedupe_key(self):
        c = V["cases"][0]
        event = verify_coinflow_webhook(c["body"].encode(), c["header"], V["secret"], now=V["now"])
        self.assertEqual(dedupe_key(event), "Settled:78f9be3f-691f-4f8c-82f7-c70221b006e7")

    def test_parsed_body_refused(self):
        c = V["cases"][0]
        with self.assertRaises(WebhookError) as ctx:
            verify_coinflow_webhook(json.loads(c["body"]), c["header"], V["secret"], now=V["now"])
        self.assertEqual(ctx.exception.code, "body_not_raw")


if __name__ == "__main__":
    unittest.main()
