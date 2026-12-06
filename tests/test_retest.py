import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redteam_ai_toolkit import retest
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.models import Finding, FindingStatus, Severity
from redteam_ai_toolkit.repeater import RepeaterRequest, send
from redteam_ai_toolkit.storage import engagement_transaction, load_engagement
from redteam_ai_toolkit.web import finding_retest_control

STATE = {"mode": "vulnerable"}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def _reply(self, code, body):
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        mode = STATE["mode"]
        if self.path.startswith("/vuln"):
            if mode == "vulnerable":
                self._reply(200, "row: alice SECRET-ROW")
            elif mode == "fixed":
                self._reply(404, "not found")
            elif mode == "blocked":
                self._reply(403, "forbidden")
            elif mode == "login":
                self._reply(200, "<html>Please sign in <form action=/login><input type=password></form></html>")
            else:
                self._reply(200, "row: alice SECRET-ROW")
        elif self.path.startswith("/ok"):
            self._reply(500 if mode == "control-broken" else 200, "all good")
        else:
            self._reply(404, "nope")


@pytest.fixture()
def target():
    STATE["mode"] = "vulnerable"
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()


@pytest.fixture()
def ws(tmp_path, target):
    path = tmp_path / "e"
    assert main(["init-engagement", str(path), "--name", "Demo", "--operator", "analyst"]) == 0
    assert main(["add-asset", str(path), "127.0.0.1"]) == 0
    with engagement_transaction(path) as live:
        live.agent_controls.allow_network_actions = True
        live.findings.append(Finding(id="F-1", title="Row leak", severity=Severity.HIGH, summary="s", impact="i",
                                     remediation="r", evidence_ids=[], status=FindingStatus.REPRODUCED))
        engagement = live
    proof = send(path, engagement, RepeaterRequest(method="GET", url=f"http://127.0.0.1:{target}/vuln?id=1"))
    control = send(path, engagement, RepeaterRequest(method="GET", url=f"http://127.0.0.1:{target}/ok"))
    with engagement_transaction(path) as live:
        retest.set_proof(live, "F-1", poc_exchange_id=proof["exchange_id"], control_exchange_id=control["exchange_id"],
                         poc_marker="SECRET-ROW")
    return path


def _status(ws):
    return load_engagement(ws).findings[0].status


def test_reproduced_keeps_the_status(ws):
    record = retest.run(ws, "F-1")
    assert record.verdict == "reproduced" and record.id == "RT-0001" and record.method == "replay"
    assert _status(ws) == FindingStatus.REPRODUCED
    assert "Marker `SECRET-ROW` present in the replay: True" in record.evidence


def test_fixed_needs_the_control_and_moves_to_retested(ws):
    STATE["mode"] = "fixed"
    record = retest.run(ws, "F-1", notes="after patch 4")
    assert record.verdict == "fixed" and record.notes == "after patch 4"
    engagement = load_engagement(ws)
    assert engagement.findings[0].status == FindingStatus.RETESTED
    assert "RT-0001 (replay): fixed" in engagement.findings[0].retest_notes
    assert engagement.finding_retests[0].snapshot["status_before"] == "Reproduced"
    assert any(item["action"] == "finding-retest" for item in engagement.audit_log)


def test_a_changed_replay_without_a_control_is_inconclusive(ws):
    with engagement_transaction(ws) as live:
        retest.set_proof(live, "F-1", control_exchange_id="")
    STATE["mode"] = "fixed"
    assert retest.run(ws, "F-1").verdict == "inconclusive"
    assert _status(ws) == FindingStatus.REPRODUCED


def test_blocked_and_login_replays_prove_nothing(ws):
    for mode in ("blocked", "login"):
        STATE["mode"] = mode
        assert retest.run(ws, "F-1").verdict == "inconclusive"
    assert _status(ws) == FindingStatus.REPRODUCED


def test_a_control_that_changed_is_inconclusive(ws):
    STATE["mode"] = "control-broken"
    # The proof path still answers the same, so break it too by changing the marker expectation.
    with engagement_transaction(ws) as live:
        retest.set_proof(live, "F-1", poc_marker="GONE-MARKER")
    assert retest.run(ws, "F-1").verdict == "inconclusive"
    assert _status(ws) == FindingStatus.REPRODUCED


def test_a_refused_replay_raises_and_records_nothing(ws):
    with engagement_transaction(ws) as live:
        live.agent_controls.allow_network_actions = False
    with pytest.raises(Exception):
        retest.run(ws, "F-1")
    assert load_engagement(ws).finding_retests == []


def test_status_never_moves_backwards_or_out_of_closed(ws):
    STATE["mode"] = "fixed"
    with engagement_transaction(ws) as live:
        live.findings[0].status = FindingStatus.CLOSED
    retest.run(ws, "F-1")
    assert _status(ws) == FindingStatus.CLOSED
    STATE["mode"] = "vulnerable"
    retest.run(ws, "F-1")
    assert _status(ws) == FindingStatus.CLOSED
    assert [item.id for item in load_engagement(ws).finding_retests] == ["RT-0001", "RT-0002"]


def test_no_proof_exchange_is_an_error(ws):
    with engagement_transaction(ws) as live:
        retest.set_proof(live, "F-1", poc_exchange_id="", control_exchange_id="")
    with pytest.raises(ValueError, match="no proof exchange"):
        retest.run(ws, "F-1")


def test_manual_record_validation_and_effect(ws):
    with pytest.raises(ValueError):
        retest.record_manual(ws, "F-1", "maybe", "s", "e")
    with pytest.raises(ValueError):
        retest.record_manual(ws, "F-1", "fixed", "", "e")
    record = retest.record_manual(ws, "F-1", "fixed", "Checked by hand", "Screenshots in EV-9")
    assert record.method == "manual" and _status(ws) == FindingStatus.RETESTED


def test_set_proof_rejects_same_exchange_and_long_marker(ws):
    with engagement_transaction(ws) as live:
        with pytest.raises(ValueError):
            retest.set_proof(live, "F-1", control_exchange_id=live.findings[0].poc_exchange_id)
        with pytest.raises(ValueError):
            retest.set_proof(live, "F-1", poc_marker="x" * 501)


def test_storage_round_trip(ws):
    retest.run(ws, "F-1")
    loaded = load_engagement(ws)
    assert loaded.findings[0].poc_marker == "SECRET-ROW" and loaded.findings[0].poc_exchange_id
    assert loaded.finding_retests[0].verdict == "reproduced"
    assert loaded.to_json()["finding_retests"][0]["finding_id"] == "F-1"


def test_cli_surface(ws, capsys):
    STATE["mode"] = "fixed"
    assert main(["retest-run", str(ws), "F-1"]) == 0
    assert "fixed" in capsys.readouterr().out
    main(["retest-list", str(ws), "F-1"])
    assert "RT-0001" in capsys.readouterr().out
    evidence = ws.parent / "ev.md"
    evidence.write_text("by hand")
    assert main(["retest-record", str(ws), "F-1", "--verdict", "reproduced", "--summary", "back again",
                 "--evidence-file", str(evidence)]) == 0
    assert main(["finding-proof", str(ws), "F-1", "--marker", "NEW"]) == 0
    assert load_engagement(ws).findings[0].poc_marker == "NEW"


def test_web_actions_need_the_admin(ws):
    with engagement_transaction(ws) as live:
        live.admin_authority.admin_name = "someone-else"
    with pytest.raises(PermissionError):
        finding_retest_control(ws, {"action": "run", "finding_id": "F-1"})


def test_web_run_record_and_proof(ws):
    STATE["mode"] = "fixed"
    out = finding_retest_control(ws, {"action": "run", "finding_id": "F-1"})
    assert out["retest"]["verdict"] == "fixed"
    out = finding_retest_control(ws, {"action": "record", "finding_id": "F-1", "verdict": "inconclusive",
                                      "summary": "unsure", "evidence": "notes"})
    assert out["retest"]["method"] == "manual"
    out = finding_retest_control(ws, {"action": "proof", "finding_id": "F-1", "poc_marker": "M2"})
    assert out["engagement"]["findings"][0]["poc_marker"] == "M2"
    with pytest.raises(ValueError):
        finding_retest_control(ws, {"action": "bogus", "finding_id": "F-1"})


def test_mcp_has_a_read_tool_and_no_run_tool(ws):
    from redteam_ai_toolkit import mcp_server

    mcp_server.set_enabled(ws, True)
    token, _ = mcp_server.create_token(ws, "t", "read")
    retest.run(ws, "F-1")

    def rpc(payload):
        reply = mcp_server.handle(ws, method="POST", headers={"host": "127.0.0.1", "authorization": f"Bearer {token}"},
                                  body=json.dumps(payload).encode(), remote="127.0.0.1")
        return reply.body

    names = {item["name"] for item in rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
    assert "list_finding_retests" in names
    assert not [name for name in names if "retest" in name and name != "list_finding_retests"]
    out = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": "list_finding_retests", "arguments": {"id": "F-1"}}})
    assert json.loads(out["result"]["content"][0]["text"])["retests"][0]["verdict"] == "reproduced"
