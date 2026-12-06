from redteam_ai_toolkit.identity_diff import canonical_body_hash, compare, normalize_query


def _ex(url="https://lab.example.com/api/users/42", status=200, body="", head="HTTP/1.1 200 OK",
        content_type="application/json", host="lab.example.com", method="GET", truncated=False):
    return {
        "host": host, "method": method, "url": url, "status": status, "response_head": head,
        "response_body": body, "content_type": content_type, "response_truncated": truncated,
    }


def test_different_endpoint_is_not_comparable():
    base = _ex(url="https://lab.example.com/api/users/42", body="a")
    comp = _ex(url="https://lab.example.com/api/users/43", body="a")
    assert compare(base, comp).verdict == "not_comparable"


def test_dynamic_query_param_ignored_for_endpoint():
    base = _ex(url="https://lab.example.com/api/me?ts=1&page=2", body='{"a":1}')
    comp = _ex(url="https://lab.example.com/api/me?ts=9&page=2", body='{"a":1}')
    assert compare(base, comp).verdict == "shared"


def test_enforced_on_403():
    base = _ex(body='{"id":42}')
    comp = _ex(status=403, head="HTTP/1.1 403 Forbidden", body="denied")
    assert compare(base, comp).verdict == "enforced"


def test_inconclusive_when_baseline_not_200():
    base = _ex(status=500, head="HTTP/1.1 500 Error", body="x")
    comp = _ex(body="y")
    assert compare(base, comp).verdict == "inconclusive"


def test_session_expired_on_redirect_to_login():
    base = _ex(body='{"id":42}')
    comp = _ex(status=302, head="HTTP/1.1 302 Found\nLocation: https://lab.example.com/login", body="")
    assert compare(base, comp).verdict == "session_expired"


def test_shared_when_bodies_match():
    base = _ex(body='{"id":42,"name":"a"}')
    comp = _ex(body='{"id":42,"name":"a"}')
    assert compare(base, comp).verdict == "shared"


def test_candidate_bola_on_different_200_bodies():
    base = _ex(body='{"id":42,"ssn":"111"}')
    comp = _ex(body='{"id":99,"ssn":"999"}')
    result = compare(base, comp)
    assert result.verdict == "candidate_bola"
    assert result.endpoint.startswith("GET lab.example.com /api/users/42")


def test_json_dynamic_keys_stripped_before_hash():
    base = _ex(body='{"id":42,"ts":1,"nonce":"aaa"}')
    comp = _ex(body='{"id":42,"ts":2,"nonce":"bbb"}')
    assert compare(base, comp).verdict == "shared"


def test_truncated_comparison_403_is_enforced():
    base = _ex(body="x", truncated=True)
    comp = _ex(status=403, head="HTTP/1.1 403 Forbidden", body="y", truncated=True)
    assert compare(base, comp).verdict == "enforced"


def test_truncated_otherwise_inconclusive():
    base = _ex(body="x", truncated=True)
    comp = _ex(body="y")
    assert compare(base, comp).verdict == "inconclusive"


def test_normalize_query_sorts_and_drops_dynamic():
    assert normalize_query("b=2&a=1&nonce=zz") == "a=1&b=2"


def test_canonical_hash_ignores_key_order():
    assert canonical_body_hash("application/json", '{"a":1,"b":2}') == \
        canonical_body_hash("application/json", '{"b":2,"a":1}')
