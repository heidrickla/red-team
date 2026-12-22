"""The console's own outbound HTTP calls: model providers and webhooks, not scan traffic.

urllib follows a redirect with the request's headers, so a followed one would carry a bearer token to a host
nobody entered and skip the checks made on the first URL. Every call goes through ``open_url``, which sends to
the given http(s) URL and refuses to be redirected.
"""
from __future__ import annotations

from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"{req.host} redirected the request. Enter the server's direct URL.")


def open_url(request: Request, *, timeout: float, use_proxies: bool = True):
    """Open ``request``; ``use_proxies=False`` ignores the environment's proxy variables."""
    if request.type not in ("http", "https"):
        raise ValueError("Only http and https URLs can be opened.")
    handlers = [_NoRedirect()] if use_proxies else [_NoRedirect(), ProxyHandler({})]
    return build_opener(*handlers).open(request, timeout=timeout)
