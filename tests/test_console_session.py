import http.client
import json
import threading
from contextlib import contextmanager

from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import allowed_host_names, create_server


@contextmanager
def console(workspace):
    # The built UI may be absent in a checkout; the page tests serve a stand-in index.
    dist = workspace / "ui-dist"
    dist.mkdir(exist_ok=True)
    (dist / "index.html").write_text('<!doctype html><div id="root" data-test="console-index"></div>', encoding="utf-8")
    server = create_server(workspace, "127.0.0.1", 0, static_dir=dist)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def call(server, method, path, payload=None, headers=None, host=None):
    port = server.server_address[1]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        sent = {"Content-Type": "application/json", "Host": host or f"127.0.0.1:{port}", **(headers or {})}
        connection.request(method, path, body=json.dumps(payload) if payload is not None else None, headers=sent)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read().decode("utf-8")
    finally:
        connection.close()


def _workspace(tmp_path, admin="Avery"):
    engagement = Engagement(name="Session", operator="Avery")
    engagement.admin_authority.admin_name = admin
    save_engagement(tmp_path, engagement)
    return tmp_path


def test_api_requests_need_the_launch_token(tmp_path):
    workspace = _workspace(tmp_path)
    enable = {"allow_tool_execution": True, "allow_network_actions": True}
    with console(workspace) as server:
        token = {"X-RedTeam-Token": server.session_token}
        assert call(server, "GET", "/api/engagement")[0] == 401
        assert call(server, "GET", "/api/tool-runs")[0] == 401
        assert call(server, "POST", "/api/agent-controls", enable)[0] == 401
        assert call(server, "POST", "/api/agent-controls", enable, {"X-RedTeam-Token": "wrong"})[0] == 401
        assert call(server, "POST", "/api/agent-controls", enable, {"Cookie": "redteam_session_1=wrong"})[0] == 401
        assert load_engagement(workspace).agent_controls.allow_tool_execution is False
        assert call(server, "GET", "/api/engagement", headers=token)[0] == 200
        assert call(server, "POST", "/api/agent-controls", enable, token)[0] == 200
        assert load_engagement(workspace).agent_controls.allow_tool_execution is True


def test_unknown_host_headers_are_refused_even_with_the_token(tmp_path):
    workspace = _workspace(tmp_path)
    with console(workspace) as server:
        port = server.server_address[1]
        token = {"X-RedTeam-Token": server.session_token}
        for host in (f"rebind.attacker.example:{port}", "127.0.0.1:1", "127.0.0.1"):
            assert call(server, "GET", "/api/engagement", headers=token, host=host)[0] == 400, host
            status = call(server, "POST", "/api/agent-controls", {"allow_tool_execution": True}, token, host=host)[0]
            assert status == 400, host
        assert load_engagement(workspace).agent_controls.allow_tool_execution is False
        assert call(server, "GET", "/api/engagement", headers=token, host=f"localhost:{port}")[0] == 200


def test_the_launch_url_sets_a_session_cookie_for_the_page(tmp_path):
    workspace = _workspace(tmp_path)
    with console(workspace) as server:
        assert call(server, "GET", "/")[0] == 401
        assert call(server, "GET", "/?token=wrong")[0] == 401
        status, headers, _ = call(server, "GET", f"/?token={server.session_token}")
        assert status == 303 and headers["location"] == "/"
        cookie = headers["set-cookie"]
        assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
        session = {"Cookie": cookie.split(";", 1)[0]}
        status, _, body = call(server, "GET", "/", headers=session)
        assert status == 200 and 'data-test="console-index"' in body
        assert call(server, "POST", "/api/agent-controls", {"allow_tool_execution": True}, session)[0] == 200


def test_admin_authority_actor_is_the_session_not_the_body(tmp_path):
    workspace = _workspace(tmp_path, admin="Ada")
    with console(workspace) as server:
        token = {"X-RedTeam-Token": server.session_token}
        status, _, body = call(server, "POST", "/api/admin-authority", {"current_actor": "Ada", "admin_name": "Mallory"}, token)
        assert status == 400 and "Admin authority required" in json.loads(body)["error"]
    assert load_engagement(workspace).admin_authority.admin_name == "Ada"


def test_allowed_host_names_follow_the_bind_address():
    assert allowed_host_names("127.0.0.1") == {"127.0.0.1", "localhost", "::1"}
    assert allowed_host_names("192.0.2.7") == {"127.0.0.1", "localhost", "::1", "192.0.2.7"}
    assert {"127.0.0.1", "localhost"} <= allowed_host_names("0.0.0.0")
