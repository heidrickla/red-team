import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redteam_ai_toolkit import noise
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.repeater import RepeaterRequest, send
from redteam_ai_toolkit.storage import engagement_transaction


class Clock:
    def __init__(self):
        self.now = 1000.0
        self.slept: list[float] = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def governor(profile="balanced", **overrides):
    clock = Clock()
    base = noise.PROFILES[profile]
    from dataclasses import replace
    gov = noise.Governor(replace(base, jitter=0.0, **overrides), clock=clock, sleep=clock.sleep, rand=lambda: 0.5)
    return gov, clock


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    monkeypatch.delenv(noise.ENV, raising=False)  # the default, aggressive
    noise.reset()
    yield
    noise.reset()


def test_aggressive_by_default_off_on_request_and_unknown_profile_is_an_error(monkeypatch):
    assert noise.current_profile().name == "aggressive" and noise.governor() is not None
    monkeypatch.setenv(noise.ENV, "off")
    assert noise.governor() is None and noise.status() == {"profile": "", "enabled": False}
    monkeypatch.setenv(noise.ENV, "loud")
    with pytest.raises(ValueError, match="quiet, balanced, aggressive or off"):
        noise.current_profile()


def test_token_bucket_allows_a_burst_then_paces():
    gov, clock = governor(rate=2.0, burst=3)
    for _ in range(3):
        with gov.paced("a.example"):
            pass
    assert clock.slept == []
    with gov.paced("a.example"):
        pass
    assert clock.slept and abs(sum(clock.slept) - 0.5) < 1e-6
    with gov.paced("b.example"):  # another host has its own bucket
        pass
    assert abs(sum(clock.slept) - 0.5) < 1e-6


def test_jitter_waits_before_each_send():
    clock = Clock()
    from dataclasses import replace
    gov = noise.Governor(replace(noise.PROFILES["quiet"], burst=5, rate=100.0), clock=clock, sleep=clock.sleep, rand=lambda: 0.5)
    with gov.paced("a.example"):
        pass
    assert clock.slept == [0.375]


def test_backoff_on_429_doubles_honours_retry_after_and_clears():
    gov, clock = governor(backoff_base=2.0, backoff_cap=30.0, burst=10, rate=100.0)
    assert gov.observe("a.example", 429) == 2.0
    assert gov.observe("a.example", 503) == 4.0
    assert gov.observe("a.example", 429, "20") == 20.0
    assert gov.observe("a.example", 429, "9999") == 30.0  # capped
    with gov.paced("a.example"):
        pass
    assert sum(clock.slept) >= 30.0 - 1e-6
    assert gov.observe("a.example", 200) == 0.0
    assert gov.observe("a.example", 429) == 2.0  # failure count reset
    assert gov.observe("a.example", 404) == 0.0


def test_in_flight_limit_blocks_a_second_request():
    gov, _ = governor(in_flight=1, burst=10, rate=100.0)
    entered = threading.Event()
    release = threading.Event()
    second_done = threading.Event()

    def first():
        with gov.paced("a.example"):
            entered.set()
            release.wait(5)

    def second():
        with gov.paced("a.example"):
            second_done.set()

    t1 = threading.Thread(target=first)
    t1.start()
    entered.wait(5)
    t2 = threading.Thread(target=second)
    t2.start()
    assert not second_done.wait(0.3)
    release.set()
    t1.join(5)
    t2.join(5)
    assert second_done.is_set()


def test_cache_expires_and_skips_errors():
    gov, clock = governor(cache_ttl=10.0)
    key = gov.cache_key("GET", "http://a.example/x", [("Cookie", "1")])
    assert key != gov.cache_key("GET", "http://a.example/x", [("Cookie", "2")])
    gov.cache_put(key, {"status": 200, "body": "ok"})
    assert gov.cache_get(key)["body"] == "ok"
    clock.now += 11
    assert gov.cache_get(key) is None
    gov.cache_put(key, {"status": 500, "body": "bad"})
    assert gov.cache_get(key) is None


def test_tune_only_lowers_and_is_a_noop_when_off(monkeypatch):
    args = ("-jsonl", "-rate-limit", "20", "-c", "5", "-u", "http://x")
    assert noise.tune("nuclei", args) == args  # the default aggressive profile caps nothing the adapters set
    monkeypatch.setenv(noise.ENV, "off")
    assert noise.tune("naabu", ("-rate", "100")) == ("-rate", "100")
    monkeypatch.setenv(noise.ENV, "quiet")
    assert noise.tune("nuclei", args) == ("-jsonl", "-rate-limit", "2", "-c", "1", "-u", "http://x")
    assert noise.tune("ffuf", ("-rate", "50", "-t", "5")) == ("-rate", "2", "-t", "1")
    assert noise.tune("naabu", ("-rate", "100", "-c", "10")) == ("-rate", "2", "-c", "1")
    assert noise.tune("nmap", ("-sT", "-T3", "-n")) == ("-sT", "-T2", "-n")
    monkeypatch.setenv(noise.ENV, "aggressive")
    assert noise.tune("nuclei", ("-rate-limit", "20", "-c", "5")) == ("-rate-limit", "20", "-c", "5")
    assert noise.tune("nmap", ("-T2",)) == ("-T2",)  # never raised


class _Handler(BaseHTTPRequestHandler):
    hits = 0

    def log_message(self, *_a):
        pass

    def do_GET(self):
        type(self).hits += 1
        raw = json.dumps({"n": type(self).hits}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture()
def ws(tmp_path):
    _Handler.hits = 0
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    path = tmp_path / "e"
    assert main(["init-engagement", str(path), "--name", "Demo", "--operator", "analyst"]) == 0
    assert main(["add-asset", str(path), "127.0.0.1"]) == 0
    with engagement_transaction(path) as live:
        live.agent_controls.allow_network_actions = True
    yield path, httpd.server_address[1]
    httpd.shutdown()


def test_repeater_caches_plain_gets_only_under_a_profile(ws, monkeypatch):
    path, port = ws
    from redteam_ai_toolkit.storage import load_engagement
    url = f"http://127.0.0.1:{port}/a"
    engagement = load_engagement(path)
    monkeypatch.setenv(noise.ENV, "off")
    send(path, engagement, RepeaterRequest(method="GET", url=url))
    send(path, engagement, RepeaterRequest(method="GET", url=url))
    assert _Handler.hits == 2  # governor off: every send is real
    monkeypatch.setenv(noise.ENV, "aggressive")
    first = send(path, engagement, RepeaterRequest(method="GET", url=url))
    second = send(path, engagement, RepeaterRequest(method="GET", url=url))
    assert _Handler.hits == 3 and second.get("cached") and second["exchange_id"] == first["exchange_id"]
    send(path, engagement, RepeaterRequest(method="GET", url=url, no_cache=True))
    assert _Handler.hits == 4


def test_a_refused_request_is_never_cached_or_sent(ws, monkeypatch):
    path, port = ws
    from redteam_ai_toolkit.storage import load_engagement
    monkeypatch.setenv(noise.ENV, "aggressive")
    with pytest.raises(PermissionError):
        send(path, load_engagement(path), RepeaterRequest(method="GET", url="http://203.0.113.9/"))
    assert _Handler.hits == 0


def test_noise_status_command(capsys, monkeypatch):
    main(["noise-status"])
    assert "profile: aggressive" in capsys.readouterr().out
    monkeypatch.setenv(noise.ENV, "off")
    main(["noise-status"])
    assert "off" in capsys.readouterr().out
    monkeypatch.setenv(noise.ENV, "quiet")
    main(["noise-status"])
    assert "profile: quiet" in capsys.readouterr().out
