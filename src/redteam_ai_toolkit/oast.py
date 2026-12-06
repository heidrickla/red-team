"""An out-of-band application security testing (OAST) callback fabric, loopback-bound.

A worker mints a token, plants its URL in a payload (a blind SSRF body, an XXE entity, a log4j string),
and later polls for callbacks. A hit is proof the payload reached a parser that made an outbound
request. The listener binds loopback only; reaching it from a target is the operator's job, through a
tunnel whose public base URL is supplied in config. Tokens are per-engagement and time-boxed.

Storage is a SQLite file under ``<workspace>/oast/oast.db``. Runtime dependency is the standard
library alone. This mirrors artex's OAST, ported to Python, and is off unless a service is started.
"""
from __future__ import annotations

import base64
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path

TOKEN_CHARS = 12
DEFAULT_TTL_MINUTES = 60
MIN_TTL_MINUTES = 1
MAX_TTL_MINUTES = 24 * 60
MAX_CALLBACK_BODY = 64 * 1024
_GLOBAL_PER_SEC = 200
_PER_TOKEN_PER_SEC = 20


def mint_token() -> str:
    raw = base64.b32encode(secrets.token_bytes(8)).decode("ascii").rstrip("=").lower()
    return raw[:TOKEN_CHARS]


def _is_loopback(host: str) -> bool:
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return host in ("localhost",)


@dataclass
class OastInteraction:
    id: int
    token: str
    ts: float
    method: str
    host: str
    path: str
    peer: str
    user_agent: str

    def to_json(self) -> dict[str, object]:
        return {
            "id": self.id, "token": self.token, "ts": self.ts, "method": self.method,
            "host": self.host, "path": self.path, "peer": self.peer, "user_agent": self.user_agent,
        }


class OastStore:
    """Tokens and their callbacks. Append-only; a connection per instance guarded by a lock."""

    def __init__(self, workspace: Path) -> None:
        self.path = Path(workspace) / "oast" / "oast.db"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(str(self.path), check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._connection.execute(
                "CREATE TABLE IF NOT EXISTS tokens (token TEXT PRIMARY KEY, label TEXT, created REAL, expires REAL)"
            )
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS interactions (
                       id INTEGER PRIMARY KEY, token TEXT, ts REAL, method TEXT, host TEXT,
                       path TEXT, peer TEXT, user_agent TEXT)"""
            )
            self._connection.commit()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def mint(self, label: str, ttl_minutes: int = DEFAULT_TTL_MINUTES) -> dict[str, object]:
        ttl = max(MIN_TTL_MINUTES, min(int(ttl_minutes), MAX_TTL_MINUTES))
        now = time.time()
        for _ in range(5):
            token = mint_token()
            try:
                with self._lock:
                    self._connection.execute(
                        "INSERT INTO tokens (token, label, created, expires) VALUES (?,?,?,?)",
                        (token, label, now, now + ttl * 60),
                    )
                    self._connection.commit()
                return {"token": token, "label": label, "expires": now + ttl * 60, "ttl_minutes": ttl}
            except sqlite3.IntegrityError:
                continue
        raise RuntimeError("Could not mint a unique OAST token.")

    def valid_token(self, token: str) -> bool:
        with self._lock:
            row = self._connection.execute("SELECT expires FROM tokens WHERE token=?", (token,)).fetchone()
        return bool(row) and float(row["expires"]) >= time.time()

    def record(self, token: str, method: str, host: str, path: str, peer: str, user_agent: str) -> None:
        with self._lock:
            self._connection.execute(
                """INSERT INTO interactions (token, ts, method, host, path, peer, user_agent)
                   VALUES (?,?,?,?,?,?,?)""",
                (token, time.time(), method, host, path, peer, user_agent),
            )
            self._connection.commit()

    def poll(self, token: str, after_id: int = 0, limit: int = 50) -> dict[str, object]:
        limit = max(1, min(int(limit), 200))
        with self._lock:
            rows = self._connection.execute(
                """SELECT * FROM interactions WHERE token=? AND id>? ORDER BY id ASC LIMIT ?""",
                (token, int(after_id), limit),
            ).fetchall()
        items = [OastInteraction(
            id=row["id"], token=row["token"], ts=row["ts"], method=row["method"], host=row["host"],
            path=row["path"], peer=row["peer"], user_agent=row["user_agent"]).to_json() for row in rows]
        next_after = items[-1]["id"] if items else after_id
        return {"interactions": items, "next_after_id": next_after}


class _RateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._second = 0
        self._global = 0
        self._per_token: dict[str, int] = {}

    def allow(self, token: str) -> bool:
        now = int(time.time())
        with self._lock:
            if now != self._second:
                self._second, self._global, self._per_token = now, 0, {}
            if self._global >= _GLOBAL_PER_SEC:
                return False
            used = self._per_token.get(token, 0)
            if used >= _PER_TOKEN_PER_SEC:
                return False
            self._global += 1
            self._per_token[token] = used + 1
            return True


def _token_from_request(handler: BaseHTTPRequestHandler) -> str:
    path = handler.path.lstrip("/")
    if path.startswith("t/"):
        return path[2:].split("/", 1)[0].split("?", 1)[0]
    host = handler.headers.get("Host", "").split(":", 1)[0]
    return host.split(".", 1)[0] if host else ""


class OastServer:
    """A loopback HTTP listener that records valid callbacks into an :class:`OastStore`."""

    def __init__(self, store: OastStore, host: str = "127.0.0.1", port: int = 0,
                 public_url: str = "") -> None:
        if not _is_loopback(host):
            raise ValueError("The OAST listener binds a loopback address only.")
        self.store = store
        self.public_url = public_url.rstrip("/")
        self._limiter = _RateLimiter()
        self._httpd = ThreadingHTTPServer((host, port), self._handler_factory())
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return self._httpd.server_address[1]

    def callback_url(self, token: str) -> str:
        base = self.public_url or f"http://127.0.0.1:{self.port}"
        return f"{base}/t/{token}"

    def start(self) -> None:
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()

    def _handler_factory(self):
        store, limiter = self.store, self._limiter

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _ack(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def _handle(self):
                token = _token_from_request(self)
                length = min(int(self.headers.get("Content-Length", 0) or 0), MAX_CALLBACK_BODY)
                if length:
                    self.rfile.read(length)
                if token and limiter.allow(token) and store.valid_token(token):
                    store.record(
                        token, self.command, self.headers.get("Host", ""), self.path,
                        self.client_address[0], self.headers.get("User-Agent", ""),
                    )
                self._ack()

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_HEAD = _handle

        return _Handler
