import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.storage import engagement_transaction, load_engagement
from redteam_ai_toolkit.traffic import Exchange, TrafficStore
from redteam_ai_toolkit.web import (
    create_server,
    identity_diff,
    oast_mint_token,
    oast_poll_token,
    repeater_send_request,
    traffic_exchange,
    traffic_list,
    update_notification_channels,
)


class _Target(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def do_GET(self):
        payload = json.dumps({"path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture()
def target_port():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()


@pytest.fixture()
def workspace(tmp_path):
    main(["init-engagement", str(tmp_path), "--name", "Demo", "--operator", "analyst"])
    main(["add-asset", str(tmp_path), "127.0.0.1"])
    with engagement_transaction(tmp_path) as live:
        live.agent_controls.allow_network_actions = True
    return tmp_path


def test_repeater_route_records_and_lists(workspace, target_port):
    result = repeater_send_request(workspace, {"method": "get", "url": f"http://127.0.0.1:{target_port}/api/u/1",
                                               "headers": ["X-Test: 1"]})
    assert result["status"] == 200
    listing = traffic_list(workspace, {"host": ["127.0.0.1"]})
    assert listing["total"] == 1 and listing["exchanges"][0]["id"] == result["exchange_id"]
    assert "response_body" not in listing["exchanges"][0]
    detail = traffic_exchange(workspace, result["exchange_id"])
    assert "/api/u/1" in detail["response_body"]
    assert load_engagement(workspace).audit_log[-1]["action"] == "repeater-send"


def test_repeater_route_refuses_when_frozen(workspace, target_port):
    with engagement_transaction(workspace) as live:
        live.agent_controls.frozen = True
    with pytest.raises(PermissionError):
        repeater_send_request(workspace, {"url": f"http://127.0.0.1:{target_port}/x"})


def test_repeater_route_rejects_bad_header(workspace, target_port):
    with pytest.raises(ValueError):
        repeater_send_request(workspace, {"url": f"http://127.0.0.1:{target_port}/x", "headers": ["nocolon"]})


def test_diff_identity_route(workspace):
    with TrafficStore(workspace) as store:
        a = store.record(Exchange(host="h", method="GET", url="http://h/api/me", status=200,
                                  response_body='{"id":1}', content_type="application/json"))
        b = store.record(Exchange(host="h", method="GET", url="http://h/api/me", status=403))
    assert identity_diff(workspace, {"baseline": a, "comparison": b})["verdict"] == "enforced"
    with pytest.raises(ValueError):
        identity_diff(workspace, {"baseline": a, "comparison": "missing"})


def test_oast_routes(workspace):
    minted = oast_mint_token(workspace, {"label": "ssrf", "ttl_minutes": 5})
    polled = oast_poll_token(workspace, {"token": [minted["token"]]})
    assert polled["interactions"] == []
    with pytest.raises(ValueError):
        oast_mint_token(workspace, {"label": " "})
    with pytest.raises(ValueError):
        oast_poll_token(workspace, {})


def test_notification_channel_save_remove(workspace):
    channel = {"name": "wh", "kind": "webhook", "url": "https://hooks.example/x", "min_severity": "High"}
    result = update_notification_channels(workspace, {"action": "save", "channel": channel})
    assert result["engagement"]["notification_channels"][0]["name"] == "wh"
    # saving again replaces by name rather than duplicating
    update_notification_channels(workspace, {"action": "save", "channel": {**channel, "min_severity": "Low"}})
    channels = load_engagement(workspace).notification_channels
    assert len(channels) == 1 and channels[0].min_severity == "Low"
    update_notification_channels(workspace, {"action": "remove", "name": "wh"})
    assert load_engagement(workspace).notification_channels == []
    with pytest.raises(ValueError):
        update_notification_channels(workspace, {"action": "remove", "name": "wh"})
    with pytest.raises(ValueError):
        update_notification_channels(workspace, {"action": "save", "channel": {"name": "x", "kind": "sms"}})
    with pytest.raises(ValueError):
        update_notification_channels(workspace, {"action": "save", "channel": {"name": "x", "kind": "webhook",
                                                                               "url": "ftp://nope"}})


def test_http_routes_need_the_token(workspace):
    server = create_server(workspace, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    try:
        connection.request("GET", "/api/traffic")
        response = connection.getresponse()
        response.read()
        assert response.status == 401
        connection.request("GET", "/api/traffic", headers={"X-RedTeam-Token": server.session_token})
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["total"] == 0
        connection.request("GET", "/api/traffic-exchange?id=nope", headers={"X-RedTeam-Token": server.session_token})
        response = connection.getresponse()
        response.read()
        assert response.status == 404
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(3)
