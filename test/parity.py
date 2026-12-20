"""Parity driver for test/review-attacks.test.ts: reads cases as JSON on stdin and prints the
Python verifier's verdict for each (\"ok\", a WebhookError code, or \"crash:<ExceptionType>\")."""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
from coinflow_webhook import WebhookError, verify_coinflow_webhook  # noqa: E402

cases = json.load(sys.stdin)
out = []
for c in cases:
    body = base64.b64decode(c["bodyBase64"]) if "bodyBase64" in c else c["body"]
    try:
        verify_coinflow_webhook(raw_body=body, header=c["header"], secret=c["secret"], tolerance_sec=c["tol"], now=c["now"])
        out.append("ok")
    except WebhookError as e:
        out.append(e.code)
    except Exception as e:  # a crash is a disagreement too: TS answers with a code
        out.append("crash:" + type(e).__name__)
print(json.dumps(out))
