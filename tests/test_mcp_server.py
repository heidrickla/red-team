import http.client
import json
import threading

import pytest

from redteam_ai_toolkit import mcp_server
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.storage import engagement_transaction, load_engagement
from redteam_ai_toolkit.web import create_server, mcp_control


@pytest.fixture()
def ws(tmp_path):
    main(["init-engagement", str(tmp_path), "--name", "Demo", "--operator", "analyst"])
    main(["add-asset", str(tmp_path), "127.0.0.1"])
    with engagement_transaction(tmp_path) as live:
        live.agent_controls.allow_tool_execution = True
        live.agent_controls.allow_network_actions = True
    mcp_server.set_enabled(tmp_path, True)
    return tmp_path


def call(ws, rpc, token=None, *, method="POST", remote="127.0.0.1", headers=None):
    head = {"host": "127.0.0.1", **(headers or {})}
    if token:
        head["authorization"] = f"Bearer {token}"
    return mcp_server.handle(ws, method=method, headers=head, body=json.dumps(rpc).encode(), remote=remote)


def tool_call(ws, token, name, arguments=None, request_id=1):
    reply = call(ws, {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
                      "params": {"name": name, "arguments": arguments or {}}}, token)
    return reply.body


def result_text(body):
    return body["result"]["content"][0]["text"]


def mint(ws, scope="read", name="agent"):
    return mcp_server.create_token(ws, name, scope, 7)[0]


def test_off_by_default_looks_like_an_unknown_path(tmp_path):
    main(["init-engagement", str(tmp_path), "--name", "D", "--operator", "a"])
    plaintext, _ = mcp_server.create_token(tmp_path, "t", "read", 1)
    reply = call(tmp_path, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, plaintext)
    assert reply.status == 404


def test_requires_a_valid_unrevoked_unexpired_token(ws):
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    assert call(ws, ping).status == 401
    assert call(ws, ping, "rtmcp_wrong").status == 401
    token = mint(ws)
    assert call(ws, ping, token).status == 200
    config = mcp_server.load_config(ws)
    mcp_server.revoke_token(ws, config.tokens[0].id)
    assert call(ws, ping, token).status == 401
    plaintext, made = mcp_server.create_token(ws, "old", "read", 1)
    mcp_server.mutate_config(ws, lambda c: [setattr(t, "expires_at", "2020-01-01T00:00:00Z") for t in c.tokens if t.id == made.id])
    assert call(ws, ping, plaintext).status == 401


def test_tokens_are_stored_hashed_and_shown_once(ws):
    token = mint(ws)
    text = (ws / "mcp" / "config.json").read_text(encoding="utf-8")
    assert token not in text and "sha256" in text
    assert token not in json.dumps(mcp_server.load_config(ws).public())


def test_source_allowlist_and_origin(ws):
    token = mint(ws)
    mcp_server.set_sources(ws, ["10.0.0.0/8"])
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    assert call(ws, ping, token, remote="127.0.0.1").status == 403
    assert call(ws, ping, token, remote="10.1.2.3").status == 200
    mcp_server.set_sources(ws, [])
    assert call(ws, ping, token, headers={"origin": "https://evil.example"}).status == 403
    assert call(ws, ping, token, headers={"origin": "http://127.0.0.1"}).status == 200
    with pytest.raises(ValueError):
        mcp_server.set_sources(ws, ["not-an-address"])


def test_protocol_shape(ws):
    token = mint(ws)
    init = call(ws, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}, token)
    assert init.body["result"]["protocolVersion"] == "2025-03-26"
    assert call(ws, {"jsonrpc": "2.0", "method": "notifications/initialized"}, token).status == 202
    assert call(ws, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, token, method="GET").status == 405
    assert mcp_server.handle(ws, method="POST", headers={"host": "h", "authorization": f"Bearer {token}"},
                             body=b"[]", remote="127.0.0.1").status == 400
    assert mcp_server.handle(ws, method="POST", headers={"host": "h", "authorization": f"Bearer {token}"},
                             body=b"{nope", remote="127.0.0.1").status == 400
    assert call(ws, {"jsonrpc": "2.0", "id": 9, "method": "nope"}, token).body["error"]["code"] == -32601


def test_read_token_lists_only_read_tools_and_cannot_call_control(ws):
    token = mint(ws)
    names = {t["name"] for t in call(ws, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token).body["result"]["tools"]}
    assert "engagement_summary" in names and "prepare_run" not in names and "freeze" not in names
    refused = tool_call(ws, token, "prepare_run", {"tool": "tcp-connect", "options": {"target": "127.0.0.1"}})
    assert refused["result"]["isError"] and "control scope" in result_text(refused)
    assert LiveTools(ws).list(limit=None) == []


def test_control_tools_never_approve_resume_stop_or_change_authority(ws):
    token = mint(ws, "control", "ctl")
    names = {t["name"] for t in call(ws, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, token).body["result"]["tools"]}
    for forbidden in ("approve_run", "start_run", "resume", "stop", "add_asset", "set_mode", "save_rule", "create_token"):
        assert forbidden not in names
    assert {"prepare_run", "repeater_send", "diff_identity", "oast_mint", "freeze"} <= names


def test_prepare_goes_through_the_gate_and_stays_pending(ws):
    token = mint(ws, "control")
    ok = tool_call(ws, token, "prepare_run", {"tool": "tcp-connect", "options": {"target": "127.0.0.1"}})
    assert not ok["result"]["isError"]
    job = json.loads(result_text(ok))
    assert job["status"] == "pending" and LiveTools(ws).get(job["id"])["status"] == "pending"
    outside = tool_call(ws, token, "prepare_run", {"tool": "tcp-connect", "options": {"target": "192.0.2.9"}}, 2)
    assert outside["result"]["isError"] and "outside" in result_text(outside)
    assert any(e["action"] == "mcp-control-call" for e in load_engagement(ws).audit_log)


def test_deny_rule_and_freeze_hold_for_mcp_prepares(ws):
    token = mint(ws, "control")
    main(["intercept-add-rule", str(ws), "--name", "no", "--action", "deny", "--pattern", "127.0.0.1"])
    refused = tool_call(ws, token, "prepare_run", {"tool": "tcp-connect", "options": {"target": "127.0.0.1"}})
    assert refused["result"]["isError"]
    froze = tool_call(ws, token, "freeze", request_id=2)
    assert not froze["result"]["isError"] and load_engagement(ws).agent_controls.frozen
    assert tool_call(ws, token, "engagement_summary", request_id=3) and json.loads(result_text(tool_call(ws, token, "engagement_summary", request_id=4)))["frozen"] is True


def test_read_tools_return_state(ws):
    token = mint(ws)
    summary = json.loads(result_text(tool_call(ws, token, "engagement_summary")))
    assert summary["name"] == "Demo" and summary["allowed_assets"] == ["127.0.0.1"]
    assert json.loads(result_text(tool_call(ws, token, "list_runs", request_id=2))) == []
    assert json.loads(result_text(tool_call(ws, token, "list_intercept_rules", request_id=3)))["rules"] == []
    assert "No finding" in result_text(tool_call(ws, token, "get_finding", {"id": "nope"}, 4))
    assert tool_call(ws, token, "engagement_summary", {"bogus": 1}, 5)["result"]["isError"]
    assert tool_call(ws, token, "no_such_tool", request_id=6)["error"]["code"] == -32602


def test_every_call_is_audited_without_the_token(ws):
    token = mint(ws)
    tool_call(ws, token, "engagement_summary")
    tool_call(ws, token, "get_finding", {"id": "nope"}, 2)
    log = mcp_server.audit_tail(ws)
    assert [e["tool"] for e in log] == ["engagement_summary", "get_finding"] and [e["ok"] for e in log] == [True, False]
    assert token not in json.dumps(log)


def test_admin_routes_manage_tokens_and_a_non_admin_cannot(ws):
    out = mcp_control(ws, {"action": "create-token", "name": "web", "scope": "control", "days": 3})
    assert out["token"].startswith("rtmcp_") and out["mcp"]["tokens"][0]["scope"] == "control"
    assert out["token"] not in json.dumps(out["mcp"]) and "sha256" not in json.dumps(out["mcp"])
    mcp_control(ws, {"action": "revoke-token", "id": out["token_id"]})
    assert mcp_server.load_config(ws).tokens[0].revoked
    with engagement_transaction(ws) as live:
        live.operator = "intruder"
    with pytest.raises(PermissionError):
        mcp_control(ws, {"action": "enable"})
    with pytest.raises(ValueError):
        with engagement_transaction(ws) as live:
            live.operator = "analyst"
        mcp_control(ws, {"action": "bogus"})


def test_cli_lifecycle(ws, capsys):
    assert main(["mcp-token-create", str(ws), "--name", "cli", "--scope", "read"]) == 0
    printed = capsys.readouterr().out.strip().splitlines()
    token = printed[-1]
    assert token.startswith("rtmcp_")
    main(["mcp-token-list", str(ws)])
    listing = capsys.readouterr().out
    assert "cli" in listing and token not in listing
    main(["mcp-disable", str(ws)])
    assert not mcp_server.load_config(ws).enabled


def test_served_on_the_console_with_its_own_credentials(ws):
    server = create_server(ws, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    try:
        token = mint(ws)
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})

        def post(headers):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", "/mcp", body, {"Content-Type": "application/json", **headers})
            response = conn.getresponse()
            data = response.read()
            conn.close()
            return response.status, data

        assert post({"Authorization": f"Bearer {token}"})[0] == 200
        # The console's session token does not open /mcp.
        assert post({"X-RedTeam-Token": server.session_token})[0] == 401
        # And an MCP token does not open the console API.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/engagement", headers={"Authorization": f"Bearer {token}"})
        assert conn.getresponse().status == 401
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
