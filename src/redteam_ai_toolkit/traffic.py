"""A recording store for HTTP exchanges, with substring search over an FTS5 trigram index.

The store is a single SQLite file under ``<workspace>/traffic/traffic.db``. It holds one row per
exchange: the request line and headers, the response status line and headers, and the two bodies.
Exchanges reach it from the Repeater (:mod:`redteam_ai_toolkit.repeater`) and, later, from a
recording proxy. Nothing here opens a socket or resolves a name; it only stores and reads.

The runtime dependency is the standard library alone. FTS5 ships in CPython's bundled SQLite; when a
build lacks it, recording and metadata search still work and body-substring search is skipped.
"""
from __future__ import annotations

import re
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

# Bodies at or below this many bytes are kept inline; longer ones are truncated with a marker so a
# diff can tell a cut body from a whole one. The marker matches what identity_diff looks for.
MAX_INLINE_BODY = 256 * 1024
TRUNCATION_MARKER = "…[truncated]"
# The FTS index never sees more than this much text per exchange, to keep the index bounded.
MAX_INDEX_TEXT = 4 * 1024 * 1024
_MIN_TERM = 3

_NUMERIC = re.compile(r"^[0-9]+$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{24,}$")


def template_path(path: str) -> str:
    """Collapse a URL path's variable segments to placeholders, so related requests share a key.

    A numeric, UUID, long-hex or long-token segment becomes ``{id}``, ``{uuid}``, ``{hex}`` or
    ``{token}``. This mirrors how artex groups endpoints and is what identity diffing compares on.
    """
    segments = path.split("/")
    out: list[str] = []
    for segment in segments:
        if not segment:
            out.append(segment)
        elif _NUMERIC.match(segment):
            out.append("{id}")
        elif _UUID.match(segment):
            out.append("{uuid}")
        elif _HEX.match(segment):
            out.append("{hex}")
        elif _TOKEN.match(segment):
            out.append("{token}")
        else:
            out.append(segment)
    return "/".join(out)


@dataclass
class Exchange:
    """One recorded request/response pair. ``xid`` is assigned by the store on record."""

    host: str
    method: str
    url: str
    status: int
    request_head: str = ""
    request_body: str = ""
    response_head: str = ""
    response_body: str = ""
    content_type: str = ""
    source: str = ""
    ts: float = field(default_factory=time.time)
    xid: str = ""
    url_template: str = ""
    request_truncated: bool = False
    response_truncated: bool = False

    def to_json(self) -> dict[str, object]:
        return {
            "id": self.xid, "ts": self.ts, "host": self.host, "method": self.method, "url": self.url,
            "url_template": self.url_template, "status": self.status, "content_type": self.content_type,
            "source": self.source, "request_head": self.request_head, "request_body": self.request_body,
            "response_head": self.response_head, "response_body": self.response_body,
            "request_truncated": self.request_truncated, "response_truncated": self.response_truncated,
        }


def _truncate(text: str) -> tuple[str, bool]:
    encoded = text.encode("utf-8", "replace")
    if len(encoded) <= MAX_INLINE_BODY:
        return text, False
    clipped = encoded[:MAX_INLINE_BODY].decode("utf-8", "ignore")
    return clipped + TRUNCATION_MARKER, True


def _fts_quote(term: str) -> str:
    """Quote a term as an FTS5 string literal so its punctuation is matched literally, not parsed."""
    return '"' + term.replace('"', '""') + '"'


_SEARCH_COLUMNS = """SELECT e.*, b.request_head, b.request_body, b.response_head, b.response_body
    FROM exchanges e JOIN exchange_bodies b USING (rowid)
    WHERE (? = '' OR e.host = ?) AND (? = '' OR e.url LIKE ?)"""
_SEARCH = _SEARCH_COLUMNS + " ORDER BY e.ts DESC, e.rowid DESC LIMIT ?"
_SEARCH_WITH_BODY = (
    _SEARCH_COLUMNS
    + " AND e.rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?) ORDER BY e.ts DESC, e.rowid DESC LIMIT ?"
)


class TrafficStore:
    """A SQLite-backed recorder. Open one per workspace; it creates the database on first use."""

    def __init__(self, workspace: Path) -> None:
        self.path = Path(workspace) / "traffic" / "traffic.db"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(str(self.path))
        self._connection.row_factory = sqlite3.Row
        self._fts = self._init_schema()

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> "TrafficStore":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _init_schema(self) -> bool:
        cur = self._connection
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute(
            """CREATE TABLE IF NOT EXISTS exchanges (
                   rowid INTEGER PRIMARY KEY, xid TEXT UNIQUE, ts REAL, host TEXT, method TEXT,
                   url TEXT, url_template TEXT, status INTEGER, content_type TEXT,
                   request_truncated INTEGER, response_truncated INTEGER, source TEXT)"""
        )
        cur.execute(
            """CREATE TABLE IF NOT EXISTS exchange_bodies (
                   rowid INTEGER PRIMARY KEY, request_head TEXT, request_body TEXT,
                   response_head TEXT, response_body TEXT)"""
        )
        cur.execute("CREATE INDEX IF NOT EXISTS exchanges_host ON exchanges(host)")
        fts = True
        try:
            cur.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(content, tokenize='trigram', content='')"
            )
        except sqlite3.OperationalError:
            fts = False
        cur.commit()
        return fts

    def record(self, exchange: Exchange) -> str:
        """Store one exchange, truncating oversize bodies, and return its assigned id."""
        request_body, exchange.request_truncated = _truncate(exchange.request_body)
        response_body, exchange.response_truncated = _truncate(exchange.response_body)
        if not exchange.url_template:
            exchange.url_template = template_path(urlsplit(exchange.url).path or "/")
        cur = self._connection
        cursor = cur.execute(
            """INSERT INTO exchanges (xid, ts, host, method, url, url_template, status, content_type,
                                      request_truncated, response_truncated, source)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            ("", exchange.ts, exchange.host, exchange.method, exchange.url, exchange.url_template,
             exchange.status, exchange.content_type, int(exchange.request_truncated),
             int(exchange.response_truncated), exchange.source),
        )
        rowid = int(cursor.lastrowid or 0)
        exchange.xid = f"{int(exchange.ts)}-{rowid % 10000:04d}"
        cur.execute("UPDATE exchanges SET xid=? WHERE rowid=?", (exchange.xid, rowid))
        cur.execute(
            """INSERT INTO exchange_bodies (rowid, request_head, request_body, response_head, response_body)
               VALUES (?,?,?,?,?)""",
            (rowid, exchange.request_head, request_body, exchange.response_head, response_body),
        )
        if self._fts and _indexable(exchange.content_type):
            text = " ".join([exchange.url, exchange.request_head, request_body,
                             exchange.response_head, response_body])[:MAX_INDEX_TEXT]
            cur.execute("INSERT INTO ex_fts (rowid, content) VALUES (?,?)", (rowid, text))
        cur.commit()
        return exchange.xid

    def get(self, xid: str) -> dict[str, object] | None:
        row = self._connection.execute(
            """SELECT e.*, b.request_head, b.request_body, b.response_head, b.response_body
               FROM exchanges e JOIN exchange_bodies b USING (rowid) WHERE e.xid=?""",
            (xid,),
        ).fetchone()
        return _row_to_json(row) if row else None

    def search(self, *, host: str = "", contains: str = "", body_contains: str = "", limit: int = 10) -> list[dict]:
        """Return recent exchanges, newest first, filtered by host, URL substring and body substring.

        ``body_contains`` uses the FTS trigram index and needs a term of three characters or more.
        """
        limit = max(1, min(limit, 100))
        # Fixed query text with bound parameters: an empty filter matches everything, so no SQL is built
        # from the caller's values.
        params: list[object] = [host, host, contains, f"%{contains}%"]
        if body_contains:
            if not self._fts:
                return []
            if len(body_contains.strip()) < _MIN_TERM:
                raise ValueError("Body search needs a term of at least three characters.")
            params.append(_fts_quote(body_contains))
            query = _SEARCH_WITH_BODY
        else:
            query = _SEARCH
        params.append(limit)
        rows = self._connection.execute(query, params).fetchall()
        return [_row_to_json(row) for row in rows]

    def count(self) -> int:
        return int(self._connection.execute("SELECT COUNT(*) FROM exchanges").fetchone()[0])


def _indexable(content_type: str) -> bool:
    kind = content_type.split(";", 1)[0].strip().casefold()
    if not kind:
        return True
    return kind.startswith("text/") or kind in {
        "application/json", "application/xml", "application/javascript",
        "application/x-www-form-urlencoded", "application/graphql",
    } or kind.endswith("+json") or kind.endswith("+xml")


def _row_to_json(row: sqlite3.Row) -> dict[str, object]:
    return {
        "id": row["xid"], "ts": row["ts"], "host": row["host"], "method": row["method"],
        "url": row["url"], "url_template": row["url_template"], "status": row["status"],
        "content_type": row["content_type"], "source": row["source"],
        "request_head": row["request_head"], "request_body": row["request_body"],
        "response_head": row["response_head"], "response_body": row["response_body"],
        "request_truncated": bool(row["request_truncated"]),
        "response_truncated": bool(row["response_truncated"]),
    }


def open_store(workspace: Path) -> TrafficStore:
    return TrafficStore(workspace)


def record_many(workspace: Path, exchanges: Iterable[Exchange]) -> list[str]:
    with closing(open_store(workspace)) as store:
        return [store.record(item) for item in exchanges]
