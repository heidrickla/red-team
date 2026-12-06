"""Deterministic authorization comparison of two recorded exchanges (BOLA/IDOR).

Given a baseline exchange (made as one identity) and a comparison exchange (the same request made as
another identity, or with no session), this classifies whether the endpoint enforced access control.
It is read-only and sends nothing: both exchanges are already in the traffic store. The verdict and
the algorithm follow artex's ``diff_identity``, ported to the standard library.

Verdicts: ``not_comparable`` (different endpoints), ``enforced`` (comparison was refused),
``session_expired`` (comparison was bounced to a login), ``shared`` (same body, so the resource is
not identity-bound), ``candidate_bola`` (a different 200 body for the same endpoint, the signal worth
a human's look), and ``inconclusive``. The result carries no credentials, cookies or response
headers.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit

# Query parameters and body keys whose value changes between two otherwise-identical requests for
# reasons unrelated to identity. They are dropped before comparison. Kept in step with artex.
DYNAMIC_QUERY = frozenset({"ts", "nonce", "request_id", "trace_id", "_", "cb"})
DYNAMIC_KEYS = frozenset({"timestamp", "nonce", "request_id", "trace_id", "ts"})
_LOGIN_LOCATION = ("login", "signin", "auth", "session")
_LOGIN_BODY = ("please log in", "not logged in", "unauthorized", "sign in", "session expired")
_TRUNCATION_MARKER = "…[truncated]"
_MAX_JSON_BODY = 2 * 1024 * 1024
_LOGIN_BODY_SCAN = 64 * 1024


@dataclass(frozen=True)
class DiffResult:
    verdict: str
    reason: str
    endpoint: str = ""

    def to_json(self) -> dict[str, str]:
        return {"verdict": self.verdict, "reason": self.reason, "endpoint": self.endpoint}


def _header(head: str, name: str) -> str:
    """The first value of a header in a raw head block, case-insensitively, or an empty string."""
    wanted = name.casefold()
    for line in head.splitlines()[1:]:
        if ":" in line:
            key, _, value = line.partition(":")
            if key.strip().casefold() == wanted:
                return value.strip()
    return ""


def normalize_query(query: str) -> str:
    pairs = [(key, value) for key, value in parse_qsl(query, keep_blank_values=True)
             if key not in DYNAMIC_QUERY]
    pairs.sort()
    return urlencode(pairs)


def _strip_dynamic(value: object) -> object:
    if isinstance(value, dict):
        return {key: _strip_dynamic(item) for key, item in value.items() if key not in DYNAMIC_KEYS}
    if isinstance(value, list):
        return [_strip_dynamic(item) for item in value]
    return value


def _looks_json(content_type: str, body: str) -> bool:
    if "json" in content_type.casefold():
        return True
    stripped = body.lstrip()
    return stripped[:1] in ("{", "[")


def canonical_body_hash(content_type: str, body: str) -> str:
    """A SHA-256 over the body, canonicalized: JSON gets dynamic keys stripped and keys sorted."""
    if body and _looks_json(content_type, body) and len(body) <= _MAX_JSON_BODY:
        try:
            decoded = json.loads(body)
        except (ValueError, RecursionError):
            canonical = body
        else:
            canonical = json.dumps(_strip_dynamic(decoded), sort_keys=True, separators=(",", ":"))
    else:
        canonical = body
    return hashlib.sha256(canonical.encode("utf-8", "replace")).hexdigest()


def _endpoint_key(exchange: dict) -> str:
    parts = urlsplit(exchange.get("url", ""))
    method = str(exchange.get("method", "")).upper()
    host = str(exchange.get("host", "") or parts.hostname or "").casefold()
    query = normalize_query(parts.query)
    tail = f"?{query}" if query else ""
    return f"{method} {host} {parts.path or '/'}{tail}"


def _is_truncated(exchange: dict) -> bool:
    if exchange.get("response_truncated"):
        return True
    return str(exchange.get("response_body", "")).endswith(_TRUNCATION_MARKER)


def _login_hint(exchange: dict) -> bool:
    location = _header(str(exchange.get("response_head", "")), "location").casefold()
    if any(token in location for token in _LOGIN_LOCATION):
        return True
    if int(exchange.get("status", 0) or 0) == 200:
        body = str(exchange.get("response_body", ""))[:_LOGIN_BODY_SCAN].casefold()
        return any(phrase in body for phrase in _LOGIN_BODY)
    return False


def looks_like_login(exchange: dict) -> bool:
    """True when the response is a bounce to a login or a session-expired page."""
    return _login_hint(exchange)


def compare(baseline: dict, comparison: dict) -> DiffResult:
    """Classify a baseline/comparison pair. Inputs are exchange dicts from the traffic store."""
    endpoint = _endpoint_key(baseline)
    if endpoint != _endpoint_key(comparison):
        return DiffResult("not_comparable", "The two exchanges are for different endpoints.", endpoint)

    base_status = int(baseline.get("status", 0) or 0)
    comp_status = int(comparison.get("status", 0) or 0)

    if _is_truncated(baseline) or _is_truncated(comparison):
        if comp_status in (401, 403):
            return DiffResult("enforced", "The comparison identity was refused (truncated bodies).", endpoint)
        return DiffResult("inconclusive", "A body was truncated, so the bodies cannot be compared.", endpoint)

    if base_status != 200:
        return DiffResult("inconclusive", f"The baseline did not return 200 (was {base_status}).", endpoint)
    if comp_status in (401, 403):
        return DiffResult("enforced", f"The comparison identity was refused ({comp_status}).", endpoint)

    login = _login_hint(comparison)
    if 300 <= comp_status < 400 and login:
        return DiffResult("session_expired", "The comparison was redirected to a login.", endpoint)
    if comp_status != 200:
        return DiffResult("inconclusive", f"The comparison returned {comp_status}.", endpoint)

    base_hash = canonical_body_hash(str(baseline.get("content_type", "")), str(baseline.get("response_body", "")))
    comp_hash = canonical_body_hash(str(comparison.get("content_type", "")), str(comparison.get("response_body", "")))

    if login and base_hash != comp_hash:
        return DiffResult("session_expired", "The comparison body looks like a login page.", endpoint)
    base_empty = not str(baseline.get("response_body", "")).strip()
    comp_empty = not str(comparison.get("response_body", "")).strip()
    if base_hash == comp_hash or (base_empty and comp_empty):
        return DiffResult("shared", "Both identities saw the same body, so it is not identity-bound.", endpoint)
    return DiffResult(
        "candidate_bola",
        "The comparison identity got a different 200 body for the same endpoint; review for BOLA/IDOR.",
        endpoint,
    )
