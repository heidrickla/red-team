import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.repeater import RepeaterRequest, send
from redteam_ai_toolkit.storage import save_engagement
from redteam_ai_toolkit.traffic import TrafficStore


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):  # keep the test output quiet
        pass

    def do_GET(self):
        payload = json.dumps({"seen_path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()


def _engagement(workspace, *, allowed, network=True):
    engagement = Engagement(name="t", operator="analyst")
    engagement.rules_of_engagement.allowed_assets = allowed
    engagement.agent_controls.allow_network_actions = network
    save_engagement(workspace, engagement)
    return engagement


def test_send_records_exchange(tmp_path, server):
    engagement = _engagement(tmp_path, allowed=["127.0.0.1"])
    result = send(tmp_path, engagement, RepeaterRequest(
        method="GET", url=f"http://127.0.0.1:{server}/api/users/42"))
    assert result["status"] == 200
    assert result["exchange_id"]
    body = json.loads(result["body"])
    assert body["seen_path"] == "/api/users/42"
    with TrafficStore(tmp_path) as store:
        got = store.get(result["exchange_id"])
    assert got["source"] == "repeater"
    assert got["host"] == "127.0.0.1"


def test_verbatim_target_is_preserved(tmp_path, server):
    engagement = _engagement(tmp_path, allowed=["127.0.0.1"])
    result = send(tmp_path, engagement, RepeaterRequest(
        method="GET", url=f"http://127.0.0.1:{server}/a/%2e%2e/b?x=1&x=2"))
    body = json.loads(result["body"])
    assert body["seen_path"] == "/a/%2e%2e/b?x=1&x=2"


def test_out_of_scope_host_refused(tmp_path, server):
    engagement = _engagement(tmp_path, allowed=["198.51.100.7"])
    with pytest.raises(PermissionError):
        send(tmp_path, engagement, RepeaterRequest(
            method="GET", url=f"http://127.0.0.1:{server}/x"))


def test_network_actions_off_refused(tmp_path, server):
    engagement = _engagement(tmp_path, allowed=["127.0.0.1"], network=False)
    with pytest.raises(PermissionError):
        send(tmp_path, engagement, RepeaterRequest(
            method="GET", url=f"http://127.0.0.1:{server}/x"))


def test_bad_url_refused(tmp_path):
    engagement = _engagement(tmp_path, allowed=["127.0.0.1"])
    with pytest.raises(ValueError):
        send(tmp_path, engagement, RepeaterRequest(method="GET", url="ftp://127.0.0.1/x"))
