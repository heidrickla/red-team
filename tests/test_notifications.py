import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from redteam_ai_toolkit.notifications import (
    NotificationChannel,
    dispatch,
    finding_event,
    severity_rank,
)

import pytest


class _Sink(BaseHTTPRequestHandler):
    received: list = []

    def log_message(self, *_a):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        _Sink.received.append(json.loads(self.rfile.read(length)))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture()
def sink():
    _Sink.received = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Sink)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()


def _event(severity="High", title="BOLA on /api/users", summary="s", etype="finding_created"):
    return {"type": etype, "severity": severity, "title": title, "summary": summary, "engagement": "t"}


def test_severity_rank_order():
    assert severity_rank("Critical") > severity_rank("High") > severity_rank("Low")
    assert severity_rank("nonsense") == 0


def test_webhook_delivers(sink):
    channel = NotificationChannel(name="wh", kind="webhook", url=f"http://127.0.0.1:{sink}/hook",
                                  allow_local=True, min_severity="Low")
    results = dispatch([channel], _event())
    assert results == [{"channel": "wh", "ok": True}]
    assert _Sink.received and _Sink.received[0]["event"]["title"] == "BOLA on /api/users"


def test_min_severity_filters(sink):
    channel = NotificationChannel(name="wh", kind="webhook", url=f"http://127.0.0.1:{sink}/hook",
                                  allow_local=True, min_severity="Critical")
    assert dispatch([channel], _event(severity="Medium")) == []
    assert _Sink.received == []


def test_keyword_filters(sink):
    base = dict(kind="webhook", url=f"http://127.0.0.1:{sink}/hook", allow_local=True, min_severity="Info")
    excl = NotificationChannel(name="x", exclude_keywords=["BOLA"], **base)
    incl = NotificationChannel(name="i", include_keywords=["xss"], **base)
    assert dispatch([excl], _event()) == []
    assert dispatch([incl], _event()) == []
    assert dispatch([NotificationChannel(name="ok", include_keywords=["bola"], **base)], _event())[0]["ok"]


def test_status_change_respected(sink):
    channel = NotificationChannel(name="wh", kind="webhook", url=f"http://127.0.0.1:{sink}/hook",
                                  allow_local=True, min_severity="Info", on_status_change=False)
    assert dispatch([channel], _event(etype="finding_status_changed")) == []


def test_ssrf_guard_refuses_loopback_by_default():
    channel = NotificationChannel(name="wh", kind="webhook", url="http://127.0.0.1:9/hook",
                                  min_severity="Info")
    result = dispatch([channel], _event())
    assert result[0]["ok"] is False
    assert "loopback" in result[0]["error"] or "private" in result[0]["error"]


def test_finding_event_shape():
    event = finding_event("eng", {"id": "FND-0001", "title": "t", "severity": "High",
                                   "status": "Drafted", "summary": "s"})
    assert event["type"] == "finding_created" and event["id"] == "FND-0001"


def test_drafting_a_finding_notifies_the_channel(sink, tmp_path):
    import time

    from redteam_ai_toolkit.cli import main
    from redteam_ai_toolkit.storage import engagement_transaction

    ws = tmp_path / "e"
    main(["init-engagement", str(ws), "--name", "Demo", "--operator", "analyst"])
    main(["add-evidence", str(ws), "--title", "t", "--source", "s", "--content", "c"])
    main(["notify-add-channel", str(ws), "--name", "wh", "--kind", "webhook", "--allow-local",
          "--url", f"http://127.0.0.1:{sink}/hook", "--min-severity", "High"])
    main(["draft-finding", str(ws), "--title", "Weak TLS", "--severity", "High", "--evidence-id", "EVD-0001"])
    deadline = time.time() + 5
    while not _Sink.received and time.time() < deadline:
        time.sleep(0.05)
    assert _Sink.received, "the channel should have received the finding event"
    event = _Sink.received[0]["event"]
    assert event["type"] == "finding_created" and event["title"] == "Weak TLS"
    with engagement_transaction(ws) as live:
        assert live.findings[0].id == event["id"]
