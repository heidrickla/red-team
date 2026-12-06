import http.client
from urllib.parse import urlsplit

import pytest

from redteam_ai_toolkit.oast import (
    MAX_TTL_MINUTES,
    OastServer,
    OastStore,
    mint_token,
)


def _get(url: str) -> bytes:
    parts = urlsplit(url)
    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    try:
        connection.request("GET", parts.path + (f"?{parts.query}" if parts.query else ""))
        return connection.getresponse().read()
    finally:
        connection.close()


def test_mint_token_shape():
    token = mint_token()
    assert len(token) == 12 and token.isalnum() and token.islower()


def test_ttl_is_clamped(tmp_path):
    store = OastStore(tmp_path)
    assert store.mint("x", ttl_minutes=99999)["ttl_minutes"] == MAX_TTL_MINUTES
    assert store.mint("y", ttl_minutes=0)["ttl_minutes"] == 1
    store.close()


def test_listener_refuses_non_loopback(tmp_path):
    store = OastStore(tmp_path)
    with pytest.raises(ValueError):
        OastServer(store, host="0.0.0.0")
    store.close()


def test_callback_recorded_and_polled(tmp_path):
    store = OastStore(tmp_path)
    minted = store.mint("blind-ssrf")
    token = minted["token"]
    server = OastServer(store, host="127.0.0.1", port=0)
    server.start()
    try:
        url = server.callback_url(token) + "/beacon?x=1"
        assert _get(url) == b"ok"
        result = store.poll(token)
    finally:
        server.stop()
        store.close()
    assert len(result["interactions"]) == 1
    hit = result["interactions"][0]
    assert hit["token"] == token
    assert hit["path"].endswith("/beacon?x=1")
    assert result["next_after_id"] == hit["id"]


def test_unknown_token_not_recorded(tmp_path):
    store = OastStore(tmp_path)
    server = OastServer(store, host="127.0.0.1", port=0)
    server.start()
    try:
        assert _get(server.callback_url("doesnotexist1") + "/x") == b"ok"
        assert store.poll("doesnotexist1")["interactions"] == []
    finally:
        server.stop()
        store.close()


def test_poll_is_incremental(tmp_path):
    store = OastStore(tmp_path)
    token = store.mint("x")["token"]
    for _ in range(3):
        store.record(token, "GET", "h", "/p", "127.0.0.1", "ua")
    first = store.poll(token, after_id=0, limit=2)
    assert len(first["interactions"]) == 2
    rest = store.poll(token, after_id=first["next_after_id"])
    assert len(rest["interactions"]) == 1
    store.close()
