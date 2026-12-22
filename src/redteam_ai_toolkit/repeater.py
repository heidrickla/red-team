"""A Burp-style Repeater: send one hand-built HTTP request and record the exchange.

Unlike artex's repeater, this one is bound by the engagement's authorization. Before a byte leaves the
host it checks the target against the typed scope (:func:`redteam_ai_toolkit.scope.check`) and the
``allow_network_actions`` control, the same gates a managed run passes. The request target is sent
verbatim, so odd paths (``/a/../b``, ``%2e%2e``) reach the server unchanged, and the response is
recorded into the traffic store for searching and identity diffing.

Runtime dependency is the standard library alone (``http.client``, ``ssl``).
"""
from __future__ import annotations

import http.client
from contextlib import nullcontext
import ssl
import time
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from urllib.parse import urlsplit

from redteam_ai_toolkit import noise, scope
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.pinned import PinnedHTTPConnection, PinnedHTTPSConnection, ResolvedHost
from redteam_ai_toolkit.scope import Target, TargetKind
from redteam_ai_toolkit.traffic import Exchange, TrafficStore

MAX_RESPONSE_BODY = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 30.0


@dataclass
class RepeaterRequest:
    method: str
    url: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""
    timeout: float = DEFAULT_TIMEOUT
    insecure: bool = False
    http_version: str = "1.1"
    no_cache: bool = False  # a governed plain GET may be answered from a short cache; set this to send it for real


def _is_ip(host: str) -> bool:
    try:
        ip_address(host)
        return True
    except ValueError:
        return False


def _target_for(host: str) -> Target:
    kind = TargetKind.IP if _is_ip(host) else TargetKind.DOMAIN
    return scope.make_target(kind, host)


def _sensitive(addr: IPv4Address | IPv6Address) -> bool:
    return bool(
        addr.is_loopback or addr.is_link_local or addr.is_multicast
        or addr.is_unspecified or addr == ip_address("169.254.169.254")
    )


def _dial_guard(host: str, port: int, allowed: list[str]) -> ResolvedHost:
    """Resolve ``host`` for dialing; refuse a loopback, link-local or metadata address unless scope lists it explicitly.

    Scope is literal and never resolved, so a scoped domain could still point at a sensitive IP. This
    resolves the host once and refuses if any candidate address is sensitive and not itself in scope. The
    caller dials the returned answer, so a rebind cannot steer the Repeater onto the metadata service or
    localhost.
    """
    try:
        resolved = ResolvedHost(host, port)
    except OSError as exc:
        raise ValueError(f"Could not resolve {host}: {exc}") from exc
    for address in resolved.addresses:
        if _sensitive(address) and not scope.in_scope(Target(TargetKind.IP, str(address)), allowed):
            raise PermissionError(
                f"{host} resolves to {address}, which is not in the authorized scope."
            )
    return resolved


def _headers_text(request_line: str, headers: list[tuple[str, str]]) -> str:
    lines = [request_line] + [f"{name}: {value}" for name, value in headers]
    return "\n".join(lines)


def send(workspace: Path, engagement: Engagement, request: RepeaterRequest) -> dict:
    """Send ``request`` under ``engagement``'s authorization and record the exchange. Returns a result dict.

    Raises ``PermissionError`` if the target is out of scope or network actions are off, ``ValueError``
    for a malformed URL or unsupported option.
    """
    controls = engagement.agent_controls
    if controls.stopped:
        raise PermissionError("Engagement stopped.")
    if not controls.allow_network_actions:
        raise PermissionError("Enable network actions in Autonomy controls first.")
    if request.http_version not in ("1.1", "1.0"):
        raise ValueError("Only HTTP/1.1 and HTTP/1.0 are supported.")

    parts = urlsplit(request.url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Use an absolute http:// or https:// URL.")
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    allowed = engagement.rules_of_engagement.allowed_assets

    scope.check(_target_for(host), allowed, controls.blocklist)
    resolved = _dial_guard(host, port, allowed)

    raw_target = parts.path or "/"
    if parts.query:
        raw_target = f"{raw_target}?{parts.query}"

    headers = list(request.headers)
    if not any(name.casefold() == "host" for name, _ in headers):
        default_host = host if port in (80, 443) else f"{host}:{port}"
        headers.insert(0, ("Host", default_host))

    governed = noise.governor()
    cache_key = ""
    if governed is not None and request.method.upper() == "GET" and not request.body and not request.no_cache:
        cache_key = governed.cache_key("GET", request.url, headers)
        cached = governed.cache_get(cache_key)
        if cached is not None:
            cached["cached"] = True
            return cached
    with governed.paced(host) if governed is not None else nullcontext():
        if parts.scheme == "https":
            context = ssl._create_unverified_context() if request.insecure else ssl.create_default_context()
            connection: http.client.HTTPConnection = PinnedHTTPSConnection(
                host, port, timeout=request.timeout, context=context, resolved=resolved
            )
        else:
            connection = PinnedHTTPConnection(host, port, timeout=request.timeout, resolved=resolved)

        started = time.monotonic()
        try:
            connection.putrequest(request.method, raw_target, skip_host=True, skip_accept_encoding=True)
            for name, value in headers:
                connection.putheader(name, value)
            connection.endheaders(request.body.encode("utf-8") if request.body else None)
            response = connection.getresponse()
            raw_body = response.read(MAX_RESPONSE_BODY + 1)
            response_body = raw_body[:MAX_RESPONSE_BODY].decode("utf-8", "replace")
            over_cap = len(raw_body) > MAX_RESPONSE_BODY
            response_headers = [(name, value) for name, value in response.getheaders()]
            status = response.status
            reason = response.reason
        except (OSError, http.client.HTTPException) as exc:
            connection.close()
            raise ValueError(f"The request to {host} failed: {exc}") from exc
        finally:
            connection.close()
    elapsed_ms = round((time.monotonic() - started) * 1000, 1)

    status_line = f"HTTP/{request.http_version} {status} {reason}"
    content_type = next((value for name, value in response_headers if name.casefold() == "content-type"), "")
    exchange = Exchange(
        host=host, method=request.method.upper(), url=request.url, status=status,
        request_head=_headers_text(f"{request.method.upper()} {raw_target} HTTP/{request.http_version}", headers),
        request_body=request.body,
        response_head=_headers_text(status_line, response_headers),
        response_body=response_body, content_type=content_type, source="repeater",
    )
    with TrafficStore(workspace) as store:
        xid = store.record(exchange)

    if governed is not None:
        governed.observe(host, status, next((v for n, v in response_headers if n.casefold() == "retry-after"), ""))
    result = {
        "exchange_id": xid, "status": status, "reason": reason, "elapsed_ms": elapsed_ms,
        "headers": response_headers, "body": response_body, "truncated": over_cap,
        "content_type": content_type,
    }
    if governed is not None and cache_key:
        governed.cache_put(cache_key, result)
    return result
