import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.storage import engagement_transaction, load_engagement
from redteam_ai_toolkit.traffic import Exchange, TrafficStore


def _init(workspace):
    assert main(["init-engagement", str(workspace), "--name", "Demo", "--operator", "analyst"]) == 0
    assert main(["add-asset", str(workspace), "127.0.0.1"]) == 0


class _Handler(BaseHTTPRequestHandler):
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
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()


def test_notify_channel_lifecycle(tmp_path, capsys):
    ws = tmp_path / "e"
    _init(ws)
    assert main(["notify-add-channel", str(ws), "--name", "wh", "--kind", "webhook",
                 "--url", "https://hooks.example/x", "--min-severity", "Low"]) == 0
    main(["notify-list", str(ws)])
    assert "wh" in capsys.readouterr().out
    assert load_engagement(ws).notification_channels[0].name == "wh"
    assert main(["notify-remove-channel", str(ws), "wh"]) == 0
    assert load_engagement(ws).notification_channels == []


def test_repeater_and_traffic_and_diff(tmp_path, capsys, server):
    ws = tmp_path / "e"
    _init(ws)
    with engagement_transaction(ws) as live:
        live.agent_controls.allow_network_actions = True

    assert main(["repeater-send", str(ws), "--url", f"http://127.0.0.1:{server}/api/users/42"]) == 0
    out = capsys.readouterr().out
    assert "200" in out and "exchange" in out

    main(["traffic-search", str(ws), "--host", "127.0.0.1"])
    search_out = capsys.readouterr().out
    assert "/api/users/42" in search_out

    # Two recorded exchanges for the same endpoint, different bodies -> candidate_bola.
    with TrafficStore(ws) as store:
        base = store.record(Exchange(host="127.0.0.1", method="GET",
                                     url="http://127.0.0.1/api/users/7", status=200,
                                     response_body='{"id":7}', content_type="application/json"))
        comp = store.record(Exchange(host="127.0.0.1", method="GET",
                                     url="http://127.0.0.1/api/users/7", status=200,
                                     response_body='{"id":8}', content_type="application/json"))
    main(["diff-identity", str(ws), base, comp])
    assert "candidate_bola" in capsys.readouterr().out


def test_oast_mint_and_poll(tmp_path, capsys):
    ws = tmp_path / "e"
    _init(ws)
    main(["oast-mint", str(ws), "--label", "ssrf"])
    token = capsys.readouterr().out.split("token:", 1)[1].split()[0]
    main(["oast-poll", str(ws), token])
    assert "next_after_id" in capsys.readouterr().out


def test_repeater_refuses_out_of_scope(tmp_path, server):
    ws = tmp_path / "e"
    assert main(["init-engagement", str(ws), "--name", "D", "--operator", "a"]) == 0
    assert main(["add-asset", str(ws), "198.51.100.9"]) == 0
    with engagement_transaction(ws) as live:
        live.agent_controls.allow_network_actions = True
    with pytest.raises(PermissionError):
        main(["repeater-send", str(ws), "--url", f"http://127.0.0.1:{server}/x"])
