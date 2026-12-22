"""Connections that go to the addresses a guard checked.

A name's owner can answer each DNS lookup differently, so a guard that checks one answer proves nothing about a
connection that looks the name up again. A guard here checks a :class:`ResolvedHost`, and the connection dials
that same answer. The hostname is still what the Host header, SNI and certificate verification use.
"""
from __future__ import annotations

import socket
from functools import partial
from http.client import HTTPConnection, HTTPSConnection
from ipaddress import IPv4Address, IPv6Address, ip_address
from urllib.request import HTTPHandler, HTTPSHandler


class ResolvedHost:
    """One DNS answer for ``host``. Raises ``OSError`` if the name does not resolve."""

    def __init__(self, host: str, port: int) -> None:
        self._answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)

    @property
    def addresses(self) -> list[IPv4Address | IPv6Address]:
        return [ip_address(answer[4][0]) for answer in self._answers]

    def dial(self, timeout: float | None) -> socket.socket:
        """Connect to the first address that accepts, in the resolver's order."""
        failure = OSError("The name resolved to no address.")
        for family, kind, proto, _name, address in self._answers:
            try:
                sock = socket.socket(family, kind, proto)
            except OSError as exc:  # an address family this host lacks
                failure = exc
                continue
            try:
                sock.settimeout(timeout)
                sock.connect(address)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                return sock
            except OSError as exc:
                failure = exc
                sock.close()
        raise failure


class PinnedHTTPConnection(HTTPConnection):
    def __init__(self, *args, resolved: ResolvedHost, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._resolved = resolved

    def connect(self) -> None:
        self.sock = self._resolved.dial(self.timeout)


class PinnedHTTPSConnection(HTTPSConnection):
    def __init__(self, *args, resolved: ResolvedHost, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._resolved = resolved

    def connect(self) -> None:
        self.sock = self._context.wrap_socket(self._resolved.dial(self.timeout), server_hostname=self.host)


class PinnedHandler(HTTPHandler, HTTPSHandler):
    """The urllib handler that opens http and https over the pinned connections."""

    def __init__(self, resolved: ResolvedHost) -> None:
        super().__init__()
        self._resolved = resolved

    def http_open(self, req):
        return self.do_open(partial(PinnedHTTPConnection, resolved=self._resolved), req)

    def https_open(self, req):
        return self.do_open(partial(PinnedHTTPSConnection, resolved=self._resolved), req)
