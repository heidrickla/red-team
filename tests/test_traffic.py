from redteam_ai_toolkit.traffic import (
    MAX_INLINE_BODY,
    TRUNCATION_MARKER,
    Exchange,
    TrafficStore,
    template_path,
)


def _exchange(**kw) -> Exchange:
    base = dict(
        host="lab.example.com", method="GET", url="https://lab.example.com/api/users/42",
        status=200, request_head="GET /api/users/42 HTTP/1.1\nHost: lab.example.com",
        response_head="HTTP/1.1 200 OK\nContent-Type: application/json",
        response_body='{"id":42,"name":"a"}', content_type="application/json", source="repeater",
    )
    base.update(kw)
    return Exchange(**base)


def test_template_path_collapses_variable_segments():
    assert template_path("/api/users/42/orders/7") == "/api/users/{id}/orders/{id}"
    assert template_path("/u/550e8400-e29b-41d4-a716-446655440000") == "/u/{uuid}"
    assert template_path("/t/deadBEEFdeadBEEF99") == "/t/{hex}"
    assert template_path("/s/sess_AbC123XyZ-9988-7766-5544") == "/s/{token}"
    assert template_path("/api/users") == "/api/users"


def test_record_get_round_trip(tmp_path):
    with TrafficStore(tmp_path) as store:
        xid = store.record(_exchange())
        assert xid
        got = store.get(xid)
        assert got is not None
        assert got["host"] == "lab.example.com"
        assert got["url_template"] == "/api/users/{id}"
        assert got["response_body"] == '{"id":42,"name":"a"}'
        assert store.count() == 1
        assert store.get("nope") is None


def test_search_by_host_url_and_body(tmp_path):
    with TrafficStore(tmp_path) as store:
        store.record(_exchange(url="https://lab.example.com/api/users/1", response_body="alpha token here"))
        store.record(_exchange(url="https://lab.example.com/api/orders/2", response_body="beta content"))
        store.record(_exchange(host="other.example.com", url="https://other.example.com/x"))

        assert len(store.search(host="lab.example.com")) == 2
        hits = store.search(contains="orders")
        assert len(hits) == 1 and "orders" in str(hits[0]["url"])
        body_hits = store.search(body_contains="alpha")
        assert len(body_hits) == 1 and "alpha" in str(body_hits[0]["response_body"])
        assert store.search(body_contains="zzz-not-present") == []


def test_body_search_rejects_short_term(tmp_path):
    with TrafficStore(tmp_path) as store:
        store.record(_exchange())
        try:
            store.search(body_contains="ab")
        except ValueError as exc:
            assert "three characters" in str(exc)
        else:  # pragma: no cover - the call must raise
            raise AssertionError("short body term should be refused")


def test_oversize_body_is_truncated(tmp_path):
    big = "x" * (MAX_INLINE_BODY + 100)
    with TrafficStore(tmp_path) as store:
        xid = store.record(_exchange(response_body=big))
        got = store.get(xid)
        assert got["response_truncated"] is True
        assert str(got["response_body"]).endswith(TRUNCATION_MARKER)
        assert len(str(got["response_body"])) < len(big)


def test_search_newest_first_and_limit(tmp_path):
    with TrafficStore(tmp_path) as store:
        for index in range(5):
            store.record(_exchange(url=f"https://lab.example.com/api/users/{index}", ts=1000 + index))
        rows = store.search(host="lab.example.com", limit=3)
        assert len(rows) == 3
        assert rows[0]["ts"] >= rows[1]["ts"] >= rows[2]["ts"]
