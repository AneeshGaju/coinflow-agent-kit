"""Coinflow webhook verification for Python, with replay protection.

Same rules as src/webhook.ts and the same test vectors (vectors/webhook-vectors.json); test/review-attacks.test.ts
also runs both verifiers on the same adversarial inputs. No dependencies beyond the standard library.

    event = verify_coinflow_webhook(raw_body=request.body, header=request.headers.get("Coinflow-Signature"),
                                    secret=os.environ["COINFLOW_VALIDATION_KEY"])

Pass the raw request body as bytes where you can (Flask: request.get_data(); Django: request.body).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from typing import Any, Iterable, Sequence, Union

DEFAULT_TOLERANCE_SEC = 300
# ASCII only and fullmatch: Python's \d matches any Unicode digit and $ matches before a trailing newline,
# so either would accept headers the TypeScript verifier refuses.
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
_T = re.compile(r"[0-9]{1,12}")


class WebhookError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _trim_ows(s: str) -> str:
    # HTTP optional whitespace is space and tab only; str.strip() would also drop \x1c-\x1f, \x85, \xa0 ...
    return s.strip(" \t")


def _parse_header(header: Union[str, Sequence[str], None]) -> tuple[str, list[str]]:
    if header is None or header == "":
        raise WebhookError("missing_header", "Coinflow-Signature header is missing")
    if not isinstance(header, str):
        values = list(header)
        if len(values) != 1:
            raise WebhookError("malformed_header", "Coinflow-Signature header appears more than once")
        header = values[0]
    t_raw: str | None = None
    v1: list[str] = []
    for raw in header.split(","):
        part = _trim_ows(raw)
        eq = part.find("=")
        if eq <= 0:
            raise WebhookError("malformed_header", f'header part "{part}" is not key=value')
        key, value = part[:eq], part[eq + 1 :]
        if key == "t":
            if t_raw is not None:
                raise WebhookError("malformed_header", "t appears more than once")
            if not _T.fullmatch(value):
                raise WebhookError("malformed_header", "t is not a unix timestamp")
            t_raw = value
        elif key == "v1":
            v1.append(value)
    if t_raw is None:
        raise WebhookError("malformed_header", "t is missing")
    if not v1:
        raise WebhookError("no_signature", "no v1 signature in header")
    return t_raw, v1


# Coinflow's events nest a few levels deep. A cap keeps the two verifiers in step: json raises
# RecursionError near 1,000 levels, while V8's JSON.parse goes much deeper.
MAX_JSON_DEPTH = 64


def _nesting_depth(body: bytes) -> int:
    depth = deepest = 0
    in_string = escaped = False
    for b in body:
        if in_string:
            if escaped:
                escaped = False
            elif b == 0x5C:
                escaped = True
            elif b == 0x22:
                in_string = False
        elif b == 0x22:
            in_string = True
        elif b in (0x7B, 0x5B):
            depth += 1
            deepest = max(deepest, depth)
        elif b in (0x7D, 0x5D):
            depth -= 1
    return deepest


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def verify_coinflow_webhook(
    raw_body: Union[str, bytes],
    header: Union[str, Sequence[str], None],
    secret: Union[str, Iterable[str]],
    tolerance_sec: int = DEFAULT_TOLERANCE_SEC,
    now: int | None = None,
) -> dict[str, Any]:
    """Return the parsed event, or raise WebhookError."""
    if isinstance(raw_body, str):
        try:
            body = raw_body.encode("utf-8")
        except UnicodeEncodeError:
            raise WebhookError("body_not_raw", "the str body has unpaired surrogates, so it isn't the bytes Coinflow sent: pass bytes")
    elif isinstance(raw_body, (bytes, bytearray)):
        body = bytes(raw_body)
    else:
        raise WebhookError("body_not_raw", "pass the raw body (str or bytes), not a parsed object")
    t_raw, candidates = _parse_header(header)
    t = int(t_raw)
    secrets = [secret] if isinstance(secret, str) else list(secret)
    secrets = [s for s in secrets if s]
    if not secrets:
        raise ValueError("no validation key configured")
    ok = False
    for s in secrets:
        # Signed over t exactly as it appears in the header, as Coinflow's snippet does.
        expected = hmac.new(s.encode(), t_raw.encode() + b"." + body, hashlib.sha256).digest()
        for c in candidates:
            # compare_digest on equal-length bytes; anything that isn't 64 hex chars can't match.
            if _HEX64.fullmatch(c) and hmac.compare_digest(bytes.fromhex(c), expected):
                ok = True
    if not ok:
        raise WebhookError("bad_signature", "signature does not match")
    now = int(time.time()) if now is None else now
    if t < now - tolerance_sec:
        raise WebhookError("stale", f"signed {now - t}s ago, more than the {tolerance_sec}s window")
    if t > now + tolerance_sec:
        raise WebhookError("from_future", f"signed {t - now}s in the future")
    if _nesting_depth(body) > MAX_JSON_DEPTH:
        raise WebhookError("body_not_json", f"body nests deeper than {MAX_JSON_DEPTH} levels")
    try:
        # Strict JSON, like JSON.parse: NaN/Infinity are refused, and invalid UTF-8 is not replaced.
        event = json.loads(body.decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise WebhookError("body_not_json", "body is not UTF-8 JSON")
    if not isinstance(event, dict) or not isinstance(event.get("eventType"), str) or not isinstance(event.get("data"), dict):
        raise WebhookError("body_not_json", "body is not a Coinflow event")
    return event


def dedupe_key(event: dict[str, Any], raw_body: Union[str, bytes, None] = None) -> str:
    """`eventType:id` (or paymentId), as Coinflow's docs suggest. Events with neither (KYC, some Withdraw
    events) fall back to a hash of the raw body, so pass raw_body or two different events share a key."""
    data = event.get("data") or {}
    ident = data.get("id") or data.get("paymentId")
    if isinstance(ident, str) and ident:
        return f'{event.get("eventType")}:{ident}'
    if raw_body is None:
        raise ValueError("this event has no id: pass raw_body so the key can use a hash of it")
    body = raw_body.encode("utf-8") if isinstance(raw_body, str) else bytes(raw_body)
    return f'{event.get("eventType")}:sha256:{hashlib.sha256(body).hexdigest()}'
