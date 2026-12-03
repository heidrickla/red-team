"""The JSON routes the console UI codes against: readiness, live progress, stop and discard, the queue, events, nodes."""
import http.client
import json
import socket
import subprocess
import sys
import threading
import time
from dataclasses import replace

import pytest

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.adapters.base import Field, FieldKind
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.audit import AuditEvent
from redteam_ai_toolkit.execution_nodes import ExecutionNode, NodeStatus, RunnerType, node_path_allowed
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.reporting import group_for
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import (
    check_node,
    create_server,
    decide_approval,
    engagement_payload,
    events_after,
    handle_chat_message,
    run_workflow_command,
    set_freeze_state,
    stop_engagement_actions,
    stop_run,
)
from ssh_fakes import HOST_KEY

PYTHON = Binary(sys.executable, ("--version",), r"Python \d")


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("Console API test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32", "127.0.0.2/32"]
    save_engagement(tmp_path, engagement)
    runtime = LiveTools(tmp_path)
    yield runtime
    # A test never leaves a run or the queue going into the next test's workspace.
    for job in runtime.list(limit=None):
        if job["status"] in {"approved", "running", "paused"}:
            try:
                runtime.stop(job["id"])
            except (ValueError, PermissionError):
                pass
    wait_until(lambda: all(job["status"] not in {"approved", "running", "paused"} for job in runtime.list(limit=None)))


def wait_until(predicate, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def wait_status(lab, job_id, statuses, timeout=10.0):
    assert wait_until(lambda: lab.get(job_id)["status"] in statuses, timeout), lab.get(job_id)
    return lab.get(job_id)


def scripted_nmap(monkeypatch, code: str, timeout: int = 60):
    """nmap's run adapter with a Python child in place of nmap, and no parser, so any lifecycle can be scripted."""
    spec = ProcessSpec(("-c", code), binary=PYTHON, timeout=timeout)
    monkeypatch.setitem(adapters.registry(), ("nmap", "run"),
                        replace(adapters.adapter("nmap", "run"), processes=lambda job: (spec,), parse=None, scrub=None))


def set_admin(workspace, name):
    engagement = load_engagement(workspace)
    engagement.admin_authority.admin_name = name
    save_engagement(workspace, engagement)


def actions(workspace):
    return [event["action"] for event in load_engagement(workspace).audit_log]


@pytest.fixture
def served(lab):
    server = create_server(lab.workspace, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def request(method, path, payload=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            headers = {"Content-Type": "application/json", "X-RedTeam-Token": server.session_token}
            connection.request(method, path, body=json.dumps(payload) if payload is not None else None, headers=headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read().decode("utf-8") or "{}")
        finally:
            connection.close()

    yield request
    server.shutdown()
    server.server_close()
    thread.join(3)


# B1 ------------------------------------------------------------------------------------------------

def test_payload_carries_readiness_per_host_with_reasons_and_groups(lab, monkeypatch):
    monkeypatch.setattr("redteam_ai_toolkit.executors.shutil.which", lambda name: None)
    engagement = load_engagement(lab.workspace)
    engagement.execution_nodes += [
        ExecutionNode("EXN-0001", "kali-lab-01", RunnerType.SSH, address="203.0.113.20", status=NodeStatus.READY,
                      available_tools={"nmap": "Nmap version 7.95"}),
        ExecutionNode("EXN-0002", "cloud-audit-01", RunnerType.SSH, address="203.0.113.21", status=NodeStatus.UNREACHABLE),
    ]
    engagement.guided_workflow.selected_target = "127.0.0.1"
    save_engagement(lab.workspace, engagement)
    payload = engagement_payload(lab.workspace)
    tools = {tool["name"]: tool["runtime"] for tool in payload["tools"]}
    assert payload["working_target"] == "127.0.0.1"
    assert [(group["id"], group["label"]) for group in payload["task_groups"]] == list(adapters.GROUPS)
    groups = {group["id"]: group["tools"] for group in payload["task_groups"]}
    assert "nmap" in groups["network"] and "burp-suite" in groups["imports"]
    assert sorted(name for names in groups.values() for name in names) == sorted(tools)
    assert all((tool["group"], tool["group_label"]) == (tool["runtime"]["group"], tool["runtime"]["group_label"])
               for tool in payload["tools"])

    nmap = tools["nmap"]
    assert (nmap["group"], nmap["group_label"]) == ("network", "Network discovery and port scanning")
    console, ready, unreachable = nmap["hosts"]
    assert (console["id"], console["ready"], console["state"]) == ("console", False, "needs")
    assert console["hostname"] == socket.gethostname() and console["kind"] == "console"
    assert (ready["hostname"], ready["kind"], unreachable["hostname"]) == ("203.0.113.20", "node", "203.0.113.21")
    assert "Needs nmap on the console host" in console["reason"] and "imported" in console["reason"]
    assert (ready["id"], ready["ready"], ready["state"]) == ("EXN-0001", True, "ready")
    assert (unreachable["ready"], unreachable["state"]) == (False, "not-ready")
    assert "unreachable" in unreachable["reason"]
    assert nmap["nodes"] == {"EXN-0001": True, "EXN-0002": False} and nmap["run_ready"] is True

    prowler = tools["prowler"]
    assert prowler["group"] == "cloud"
    assert [(host["ready"], host["state"]) for host in prowler["hosts"]] == [(False, "needs"), (False, "needs"), (False, "not-ready")]
    assert "prowler" in prowler["hosts"][1]["reason"] and "kali-lab-01" in prowler["hosts"][1]["reason"]

    burp = tools["burp-suite"]
    assert burp["group"] == "imports"
    assert [(host["ready"], host["state"]) for host in burp["hosts"]] == [(True, "import"), (False, "console-only"), (False, "console-only")]
    assert burp["hosts"][1]["reason"] == "Imports run on the console host only."

    assert tools["tcp-connect"]["hosts"][1]["state"] == "console-only"


def test_every_tool_has_the_group_the_report_uses():
    for tool in adapters.catalog():
        assert adapters.group(tool.name)["label"] == group_for(tool.name), tool.name


def test_field_json_carries_run_ref_and_node_path_root():
    data = Field("templates", FieldKind.NODE_PATH, "Templates", root="nuclei-templates").to_json()
    assert data["root"] == "nuclei-templates"
    reference = Field("sbom", FieldKind.RUN_REF, "SBOM", snapshot="sbom.json", ref_tool="syft", ref_output="sbom.json").to_json()
    assert (reference["ref_tool"], reference["ref_output"], reference["snapshot"]) == ("syft", "sbom.json", "sbom.json")
    with pytest.raises(ValueError, match="root"):
        Field("path", FieldKind.NODE_PATH, "Path", root="../etc")
    with pytest.raises(ValueError, match="root"):
        Field("target", FieldKind.IP, "Target", root="x")
    node = ExecutionNode("EXN-0001", "n", RunnerType.SSH, data_root="/opt/redteam/data")
    assert node_path_allowed(node, "/opt/redteam/data/nuclei-templates/http", "nuclei-templates")
    assert not node_path_allowed(node, "/opt/redteam/data/wordlists/a.txt", "nuclei-templates")


# B2 ------------------------------------------------------------------------------------------------

def test_live_progress_grows_in_run_json_and_is_cleared_at_the_end(lab, monkeypatch):
    scripted_nmap(monkeypatch, "import sys, time\nfor _ in range(14):\n    print('x' * 2000, flush=True)\n    time.sleep(0.25)\n")
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    lab.start(job["id"])
    seen = []
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        current = lab.get(job["id"])
        if current["status"] not in {"running", "paused"}:
            break
        live = current.get("live")
        if live and (not seen or live["elapsed"] != seen[-1]["elapsed"]):
            seen.append(live)
        time.sleep(0.05)
    final = wait_status(lab, job["id"], {"completed", "failed"})
    assert final["status"] == "completed", final
    assert "live" not in final
    assert len(seen) >= 2
    sizes = [item["sizes"]["stdout.txt"] for item in seen]
    assert sizes == sorted(sizes) and sizes[-1] > sizes[0]
    gaps = [later["elapsed"] - earlier["elapsed"] for earlier, later in zip(seen, seen[1:])]
    assert all(gap >= 0.9 for gap in gaps), gaps
    assert seen[0]["step"] == 0 and seen[0]["limit"] == 60 and seen[0]["caps"]["stdout.txt"] > 0


# B3 ------------------------------------------------------------------------------------------------

def test_stop_kills_one_run_within_a_second_and_leaves_the_engagement_active(lab, monkeypatch):
    scripted_nmap(monkeypatch, "import time; time.sleep(30)")
    processes = []
    original = subprocess.Popen

    def popen(*args, **kwargs):
        process = original(*args, **kwargs)
        processes.append(process)
        return process

    monkeypatch.setattr(subprocess, "Popen", popen)
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    lab.start(job["id"])
    assert wait_until(lambda: processes and lab.get(job["id"]).get("live"))
    started = time.monotonic()
    stopped = stop_run(lab.workspace, job["id"])
    assert time.monotonic() - started < 1.0
    assert stopped["status"] == "cancelled" and stopped["error"] == "Stopped by the operator."
    assert processes[0].poll() is not None
    engagement = load_engagement(lab.workspace)
    assert engagement.agent_controls.stopped is False and engagement.agent_controls.frozen is False
    assert {"tool-stop-requested", "tool-cancelled"} <= set(actions(lab.workspace))
    assert lab.prepare("tcp-connect", target="127.0.0.1", ports="1")["status"] == "pending"


def test_discard_takes_only_a_prepared_run_and_stop_refuses_one(lab, monkeypatch):
    scripted_nmap(monkeypatch, "import time; time.sleep(30)")
    prepared = lab.prepare("tcp-connect", target="127.0.0.1", ports="1")
    with pytest.raises(ValueError, match="discard it instead"):
        stop_run(lab.workspace, prepared["id"])
    assert lab.discard(prepared["id"])["status"] == "discarded"
    assert actions(lab.workspace)[-1] == "tool-discarded"
    with pytest.raises(ValueError, match="only a prepared run"):
        lab.discard(prepared["id"])
    running = lab.prepare("nmap", target="127.0.0.1", ports="443")
    lab.start(running["id"])
    wait_status(lab, running["id"], {"running"})
    with pytest.raises(ValueError, match="only a prepared run"):
        lab.discard(running["id"])
    assert stop_run(lab.workspace, running["id"])["status"] == "cancelled"


def test_stop_and_discard_refuse_a_non_admin(lab):
    job = lab.prepare("tcp-connect", target="127.0.0.1", ports="1")
    set_admin(lab.workspace, "Someone else")
    with pytest.raises(PermissionError, match="Admin authority"):
        lab.discard(job["id"])
    with pytest.raises(PermissionError, match="Admin authority"):
        lab.stop(job["id"])
    assert lab.get(job["id"])["status"] == "pending"


def test_stop_and_discard_routes(lab, served, monkeypatch):
    scripted_nmap(monkeypatch, "import time; time.sleep(30)")
    status, body = served("POST", "/api/tool-prepare", {"tool": "tcp-connect", "options": {"target": "127.0.0.1", "ports": "1"}})
    assert status == 200, body
    status, body = served("POST", "/api/tool-discard", {"id": body["job"]["id"]})
    assert status == 200 and body["job"]["status"] == "discarded"
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    status, body = served("POST", "/api/tool-approve", {"id": job["id"]})
    assert status == 200 and body["jobs"][0]["status"] == "running"
    status, body = served("POST", "/api/tool-stop", {"id": job["id"]})
    assert status == 200 and body["job"]["status"] == "cancelled"
    assert served("POST", "/api/tool-stop", {"id": job["id"]})[0] == 400
    set_admin(lab.workspace, "Someone else")
    other = lab.prepare("tcp-connect", target="127.0.0.1", ports="1")
    status, body = served("POST", "/api/tool-discard", {"id": other["id"]})
    assert status == 400 and "Admin authority" in body["error"]


# B4 ------------------------------------------------------------------------------------------------

def test_two_approvals_run_one_after_the_other_in_order(lab, monkeypatch):
    scripted_nmap(monkeypatch, "import time; time.sleep(1.0)")
    first = lab.prepare("nmap", target="127.0.0.1", ports="443")
    second = lab.prepare("nmap", target="127.0.0.1", ports="80")
    approved = lab.approve([first["id"], second["id"]])
    assert [job["status"] for job in approved] == ["running", "approved"]
    assert approved[1]["queue"] > approved[0]["queue"]
    assert wait_status(lab, second["id"], {"completed", "failed"})["status"] == "completed"
    events = [(event["action"], event["details"].get("job_id")) for event in load_engagement(lab.workspace).audit_log]
    order = [item for item in events if item[0] in {"tool-started", "tool-completed"}]
    assert order == [("tool-started", first["id"]), ("tool-completed", first["id"]),
                     ("tool-started", second["id"]), ("tool-completed", second["id"])]


def test_queued_run_is_revalidated_at_start(lab, monkeypatch):
    scripted_nmap(monkeypatch, "import time; time.sleep(1.0)")
    first = lab.prepare("nmap", target="127.0.0.1", ports="443")
    second = lab.prepare("tcp-connect", target="127.0.0.2", ports="1")
    lab.approve([first["id"], second["id"]])
    engagement = load_engagement(lab.workspace)
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32"]
    save_engagement(lab.workspace, engagement)
    blocked = wait_status(lab, second["id"], {"failed", "completed"})
    assert blocked["status"] == "failed" and blocked["error"].startswith("Not started:") and not blocked["started_at"]
    assert wait_status(lab, first["id"], {"completed"})["status"] == "completed"


def test_freeze_holds_the_queue_and_resume_releases_it(lab, monkeypatch):
    scripted_nmap(monkeypatch, "import time; time.sleep(0.5)")
    first = lab.prepare("nmap", target="127.0.0.1", ports="443")
    second = lab.prepare("nmap", target="127.0.0.1", ports="80")
    third = lab.prepare("nmap", target="127.0.0.1", ports="8080")
    lab.approve([first["id"], second["id"]])
    set_freeze_state(lab.workspace, frozen=True)
    assert wait_status(lab, first["id"], {"paused"})
    time.sleep(1.0)
    assert lab.get(second["id"])["status"] == "approved"
    with pytest.raises(PermissionError, match="Resume"):
        lab.approve([third["id"]])
    set_freeze_state(lab.workspace, frozen=False)
    assert wait_status(lab, second["id"], {"completed", "failed"})["status"] == "completed"
    assert lab.get(first["id"])["status"] == "completed"


def test_stop_cancels_the_queue_and_restart_never_starts_a_queued_run(lab, monkeypatch):
    scripted_nmap(monkeypatch, "import time; time.sleep(30)")
    first = lab.prepare("nmap", target="127.0.0.1", ports="443")
    second = lab.prepare("nmap", target="127.0.0.1", ports="80")
    lab.approve([first["id"], second["id"]])
    stop_engagement_actions(lab.workspace)
    assert lab.get(second["id"])["status"] == "cancelled"
    assert wait_status(lab, first["id"], {"cancelled"})["status"] == "cancelled"


def test_console_restart_marks_a_queued_run_interrupted(lab):
    job = lab.prepare("tcp-connect", target="127.0.0.1", ports="1")
    # What a console that exited with a queue leaves behind: an approved run and no queue thread.
    job.update(status="approved", approved_by="Avery", queue=1)
    lab._save(job)
    lab.recover_interrupted()
    recovered = lab.get(job["id"])
    assert recovered["status"] == "interrupted" and "never started" in recovered["error"]
    time.sleep(0.5)
    assert lab.get(job["id"])["status"] == "interrupted" and not lab.get(job["id"])["started_at"]


def test_batch_approval_is_whole_or_nothing_and_admin_only(lab):
    good = lab.prepare("tcp-connect", target="127.0.0.1", ports="1")
    done = lab.prepare("tcp-connect", target="127.0.0.1", ports="1")
    lab.discard(done["id"])
    with pytest.raises(ValueError, match="discarded"):
        lab.approve([good["id"], done["id"]])
    assert lab.get(good["id"])["status"] == "pending"
    set_admin(lab.workspace, "Someone else")
    with pytest.raises(PermissionError, match="Admin authority"):
        lab.approve([good["id"]])


def test_approve_route_takes_a_list(lab, served, monkeypatch):
    scripted_nmap(monkeypatch, "import time; time.sleep(0.5)")
    ids = [lab.prepare("nmap", target="127.0.0.1", ports=port)["id"] for port in ("443", "80")]
    status, body = served("POST", "/api/tool-approve", {"ids": ids})
    assert status == 200 and [job["status"] for job in body["jobs"]] == ["running", "approved"]
    assert served("POST", "/api/tool-approve", {"ids": []})[0] == 400
    assert wait_status(lab, ids[1], {"completed"})["status"] == "completed"


# B6 ------------------------------------------------------------------------------------------------

def test_events_after_a_cursor_are_bounded(lab, served, tmp_path):
    source = tmp_path / "evidence.txt"
    source.write_text("evidence", encoding="utf-8")
    seen = events_after(lab.workspace, None)["total"]
    job = lab.prepare("file-hash", path=str(source))
    lab.start(job["id"], background=False)
    events = events_after(lab.workspace, seen)["events"]
    assert [event["action"] for event in events[:2]] == ["tool-prepared", "tool-started"]
    assert events[0]["seq"] == seen + 1 and events[0]["details"]["job_id"] == job["id"]
    total = events_after(lab.workspace, None)["total"]
    assert events_after(lab.workspace, total)["events"] == []
    assert events_after(lab.workspace, total + 50) == {"events": [], "next": total, "total": total}
    engagement = load_engagement(lab.workspace)
    engagement.audit_log += [AuditEvent.create("note", "Avery", index=index).to_json() for index in range(250)]
    save_engagement(lab.workspace, engagement)
    page = events_after(lab.workspace, 0)
    assert len(page["events"]) == 200 and page["next"] == 200
    assert len(events_after(lab.workspace, None)["events"]) == 200
    status, body = served("GET", f"/api/events?after={page['next']}")
    assert status == 200 and body["events"][0]["seq"] == 201
    assert served("GET", "/api/events?after=-1")[0] == 400
    assert served("GET", "/api/events?after=x")[0] == 400


# B7 ------------------------------------------------------------------------------------------------

def test_workflow_command_route_matches_the_chat_path(lab, served):
    status, body = served("POST", "/api/workflow-command", {"command": "/objective Map the lab web tier"})
    assert status == 200 and body["workflow"]["objective"] == "Map the lab web tier"
    assert actions(lab.workspace)[-1] == "workflow-command"
    assert served("POST", "/api/workflow-command", {"command": "/run-command id"})[0] == 400
    set_admin(lab.workspace, "Someone else")
    status, body = served("POST", "/api/workflow-command", {"command": "/confirm-scope"})
    assert status == 400 and "Admin authority" in body["error"]
    with pytest.raises(PermissionError, match="Admin authority"):
        handle_chat_message(lab.workspace, "/confirm-scope")
    set_admin(lab.workspace, "Avery")
    for control in (lambda: set_freeze_state(lab.workspace, frozen=True), lambda: stop_engagement_actions(lab.workspace)):
        control()
        status, body = served("POST", "/api/workflow-command", {"command": "/confirm-scope"})
        assert status == 400
        assert handle_chat_message(lab.workspace, "/confirm-scope").mode == "workflow-paused"
        assert "scope" not in load_engagement(lab.workspace).guided_workflow.checkpoints
    with pytest.raises(PermissionError):
        run_workflow_command(lab.workspace, "/next")


def test_approval_decision_route_matches_the_chat_path(lab, served, tmp_path):
    source = tmp_path / "evidence.txt"
    source.write_text("evidence", encoding="utf-8")
    first = lab.prepare("file-hash", path=str(source))
    status, body = served("POST", "/api/approval-decision", {"id": first["id"], "decision": "approve"})
    assert status == 200 and body["job"]["status"] in {"running", "completed"}
    wait_status(lab, first["id"], {"completed"})
    second = lab.prepare("file-hash", path=str(source))
    status, body = served("POST", "/api/approval-decision", {"id": second["id"], "decision": "deny"})
    assert status == 200 and body["job"]["status"] == "cancelled"
    assert served("POST", "/api/approval-decision", {"id": second["id"], "decision": "maybe"})[0] == 400
    third = lab.prepare("file-hash", path=str(source))
    set_admin(lab.workspace, "Someone else")
    assert served("POST", "/api/approval-decision", {"id": third["id"], "decision": "approve"})[0] == 400
    with pytest.raises(PermissionError, match="Admin authority"):
        handle_chat_message(lab.workspace, f"/approve {third['id']}")
    set_admin(lab.workspace, "Avery")
    set_freeze_state(lab.workspace, frozen=True)
    status, body = served("POST", "/api/approval-decision", {"id": third["id"], "decision": "approve"})
    assert status == 400 and "frozen" in body["error"]
    assert handle_chat_message(lab.workspace, f"/approve {third['id']}").mode == "frozen"
    set_freeze_state(lab.workspace, frozen=False)
    stop_engagement_actions(lab.workspace)
    status, body = served("POST", "/api/approval-decision", {"id": third["id"], "decision": "deny"})
    assert status == 400 and "stopped" in body["error"]
    assert handle_chat_message(lab.workspace, f"/deny {third['id']}").mode == "stopped"
    assert lab.get(third["id"])["status"] == "pending"
    with pytest.raises(PermissionError):
        decide_approval(lab.workspace, third["id"], "approve")


def test_nodes_route_adds_and_edits_with_the_070_fields(lab, served, tmp_path):
    key = tmp_path / "id_ed25519"
    key.write_text("not read by the console", encoding="utf-8")
    added = {"name": "kali-lab-01", "address": "203.0.113.20", "username": "redteam", "port": 2201,
             "identity_file": str(key), "host_key": HOST_KEY, "data_root": "/opt/redteam/data"}
    status, body = served("POST", "/api/nodes", added)
    assert status == 200, body
    node = body["node"]
    assert (node["id"], node["runner_type"], node["status"], node["port"]) == ("EXN-0001", "ssh", "planned", 2201)
    assert (lab.workspace / "execution-nodes" / "EXN-0001" / "known_hosts").read_text(encoding="utf-8") == f"[203.0.113.20]:2201 {HOST_KEY}\n"
    status, body = served("POST", "/api/nodes", {"id": "EXN-0001", "port": 22})
    assert status == 400 and "host key" in body["error"]
    engagement = load_engagement(lab.workspace)
    engagement.execution_nodes[0].status = NodeStatus.READY
    engagement.execution_nodes[0].available_tools = {"nmap": "7.95"}
    save_engagement(lab.workspace, engagement)
    status, body = served("POST", "/api/nodes", {"id": "EXN-0001", "notes": "rack 2"})
    assert status == 200 and body["node"]["status"] == "ready" and body["node"]["notes"] == "rack 2"
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text(f"203.0.113.30 {HOST_KEY}\n", encoding="utf-8")
    status, body = served("POST", "/api/nodes", {"id": "EXN-0001", "address": "203.0.113.30", "port": 22,
                                                 "known_hosts_file": str(known_hosts), "data_root": "/srv/redteam/data"})
    assert status == 200, body
    assert (body["node"]["status"], body["node"]["available_tools"], body["node"]["data_root"]) == ("planned", {}, "/srv/redteam/data")
    assert actions(lab.workspace)[-1] == "edit-node" and "add-node" in actions(lab.workspace)
    for bad in ({**added, "address": "node.lab"}, {**added, "username": "Root!"}, {**added, "identity_file": str(tmp_path / "missing")},
                {**added, "port": 0}, {**added, "extra": "x"}, {**added, "run_user": "0:0"}, {key: value for key, value in added.items() if key != "host_key"}):
        assert served("POST", "/api/nodes", bad)[0] == 400, bad
    assert len(load_engagement(lab.workspace).execution_nodes) == 1


def test_node_routes_refuse_non_admin_freeze_and_stop_like_chat(lab, served, tmp_path):
    key = tmp_path / "id_ed25519"
    key.write_text("x", encoding="utf-8")
    added = {"name": "n", "address": "203.0.113.20", "username": "redteam", "identity_file": str(key), "host_key": HOST_KEY}
    engagement = load_engagement(lab.workspace)
    engagement.execution_nodes.append(ExecutionNode("EXN-0001", "local", RunnerType.LOCAL))
    save_engagement(lab.workspace, engagement)
    set_admin(lab.workspace, "Someone else")
    for path, payload in (("/api/nodes", added), ("/api/node-check", {"id": "EXN-0001"})):
        status, body = served("POST", path, payload)
        assert status == 400 and "Admin authority" in body["error"], path
    with pytest.raises(PermissionError, match="Admin authority"):
        handle_chat_message(lab.workspace, "/check-node EXN-0001")
    set_admin(lab.workspace, "Avery")
    routes = (("/api/nodes", added), ("/api/node-check", {"id": "EXN-0001"}))
    set_freeze_state(lab.workspace, frozen=True)
    for path, payload in routes:
        status, body = served("POST", path, payload)
        assert status == 400 and "frozen" in body["error"], (path, body)
    assert handle_chat_message(lab.workspace, "/check-node EXN-0001").mode == "frozen"
    set_freeze_state(lab.workspace, frozen=False)
    stop_engagement_actions(lab.workspace)
    for path, payload in routes:
        status, body = served("POST", path, payload)
        assert status == 400 and "stopped" in body["error"], (path, body)
    assert handle_chat_message(lab.workspace, "/check-node EXN-0001").mode == "stopped"
    assert len(load_engagement(lab.workspace).execution_nodes) == 1


def test_node_check_keeps_exactly_the_last_30_results(lab, served):
    engagement = load_engagement(lab.workspace)
    engagement.execution_nodes.append(ExecutionNode("EXN-0001", "local", RunnerType.LOCAL))
    save_engagement(lab.workspace, engagement)
    for _ in range(31):
        check_node(lab.workspace, "EXN-0001")
    status, body = served("POST", "/api/node-check", {"id": "EXN-0001"})
    assert status == 200 and body["result"]["ok"] is False and body["node"]["status"] == "disabled"
    history = load_engagement(lab.workspace).execution_nodes[0].health_history
    assert len(history) == 30
    assert history[-1]["status"] == "disabled" and "raw_output" not in history[-1]
    assert history[-1]["at"] == body["node"]["last_health_check"]["checked_at"]
    # The payload carries the same history, newest last, each with when, whether it passed and the status.
    (node,) = engagement_payload(lab.workspace)["engagement"]["execution_nodes"]
    assert len(node["health_history"]) == 30 and node["health_history"][-1]["at"] == history[-1]["at"]
    assert {"at", "ok", "status"} <= set(node["health_history"][0])
    assert actions(lab.workspace).count("check-node") == 32
    assert served("POST", "/api/node-check", {"id": "EXN-9999"})[0] == 400


def test_tool_file_serves_only_a_completed_runs_published_files(lab):
    server = create_server(lab.workspace, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def fetch(job_id, name="result.json"):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
        try:
            connection.request("GET", f"/api/tool-file?run={job_id}&file={name}",
                               headers={"X-RedTeam-Token": server.session_token})
            response = connection.getresponse()
            return response.status, response.read().decode("utf-8")
        finally:
            connection.close()

    try:
        pending = lab.prepare("tcp-connect", target="127.0.0.1", ports="1")
        directory = lab._path(pending["id"]).parent
        (directory / "result.json").write_text('{"planted": true}', encoding="utf-8")
        assert fetch(pending["id"])[0] == 404
        # A failed run's leftovers are not published either, even with a files list on record.
        lab._save({**pending, "status": "failed", "files": ["result.json"]})
        assert fetch(pending["id"])[0] == 404

        completed = lab.start(lab.prepare("tcp-connect", target="127.0.0.1", ports="1")["id"], background=False)
        assert completed["status"] == "completed" and "result.json" in completed["files"]
        status, body = fetch(completed["id"])
        assert status == 200 and "ports" in json.loads(body)
        assert fetch(completed["id"], "run.json")[0] == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_tool_file_sends_binary_evidence_byte_for_byte_as_a_download(lab, monkeypatch):
    # Bytes 0-255 are not UTF-8, as a BloodHound zip is not; the random tail makes every run's file different.
    code = "import os; open('loot.zip', 'wb').write(b'PK\\x03\\x04' + bytes(range(256)) * 64 + os.urandom(4096))"
    spec = ProcessSpec(("-c", code), binary=PYTHON, outputs=(Output("loot.zip"),), timeout=60)
    monkeypatch.setitem(adapters.registry(), ("nmap", "run"),
                        replace(adapters.adapter("nmap", "run"), processes=lambda job: (spec,), parse=None, scrub=None))
    job = lab.start(lab.prepare("nmap", target="127.0.0.1", ports="443")["id"], background=False)
    assert job["status"] == "completed" and "loot.zip" in job["files"], job
    directory = lab._path(job["id"]).parent
    server = create_server(lab.workspace, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def fetch(name):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
        try:
            connection.request("GET", f"/api/tool-file?run={job['id']}&file={name}",
                               headers={"X-RedTeam-Token": server.session_token})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    try:
        status, headers, body = fetch("loot.zip")
        assert status == 200 and body == (directory / "loot.zip").read_bytes()
        assert headers["content-type"] == "application/zip" and headers["content-length"] == str(len(body))
        assert headers["content-disposition"] == 'attachment; filename="loot.zip"'
        assert headers["x-content-type-options"] == "nosniff"
        status, headers, body = fetch("result.json")
        assert status == 200 and body == (directory / "result.json").read_bytes()
        assert headers["content-type"] == "application/json" and json.loads(body)["steps"][0]["exit_code"] == 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_agent_controls_route_takes_the_admin_only_and_never_while_frozen(lab, served):
    def controls():
        return load_engagement(lab.workspace).agent_controls.to_json()

    widen = {"allow_tool_execution": True, "allow_network_actions": True, "autonomy_mode": "plan",
             "allowlist": "nmap", "blocklist": ""}
    set_admin(lab.workspace, "Someone else")
    before, audit = controls(), actions(lab.workspace)
    status, body = served("POST", "/api/agent-controls", widen)
    assert status == 400 and "Admin authority" in body["error"]
    assert controls() == before and actions(lab.workspace) == audit

    set_admin(lab.workspace, "Avery")
    set_freeze_state(lab.workspace, frozen=True)
    before, audit = controls(), actions(lab.workspace)
    status, body = served("POST", "/api/agent-controls", widen)
    assert status == 400 and "Freeze/Stop" in body["error"]
    assert controls() == before and actions(lab.workspace) == audit

    set_freeze_state(lab.workspace, frozen=False)
    status, body = served("POST", "/api/agent-controls", widen)
    assert status == 200 and body["engagement"]["agent_controls"]["autonomy_mode"] == "plan"
    assert body["engagement"]["agent_controls"]["blocklist"] == []
    assert actions(lab.workspace)[-1] == "update-agent-controls"


def test_environment_profile_route_takes_the_admin_only_and_never_while_frozen_or_stopped(lab, served):
    def state():
        engagement = load_engagement(lab.workspace)
        return engagement.rules_of_engagement.environment_profile.value, len(engagement.audit_log)

    set_admin(lab.workspace, "Someone else")
    before = state()
    status, body = served("POST", "/api/environment-profile", {"environment_profile": "production"})
    assert status == 400 and "Admin authority" in body["error"]
    assert state() == before

    set_admin(lab.workspace, "Avery")
    set_freeze_state(lab.workspace, frozen=True)
    before = state()
    status, body = served("POST", "/api/environment-profile", {"environment_profile": "production"})
    assert status == 400 and "Freeze/Stop" in body["error"]
    assert state() == before

    set_freeze_state(lab.workspace, frozen=False)
    status, body = served("POST", "/api/environment-profile", {"environment_profile": "production"})
    assert status == 200 and body["engagement"]["rules_of_engagement"]["environment_profile"] == "production"
    row = load_engagement(lab.workspace).audit_log[-1]
    assert (row["action"], row["actor"], row["details"]) == (
        "update-environment-profile", "Avery", {"environment_profile": "production"})

    stop_engagement_actions(lab.workspace)
    before = state()
    status, body = served("POST", "/api/environment-profile", {"environment_profile": "lab"})
    assert status == 400 and "Freeze/Stop" in body["error"]
    assert state() == before
