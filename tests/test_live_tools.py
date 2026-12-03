import copy
import hashlib
import http.client
import json
import socket
import ssl
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.inventory import Asset, AssetType, DiscoveryNote, Endpoint, Service
from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.adapters.base import Provenance
from redteam_ai_toolkit.executors import Binary, LocalExecutor, ProcessSpec
from redteam_ai_toolkit.live_tools import LiveTools, tool_capability
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.scope import OUTSIDE, Target, TargetKind
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.test_cases import TestCaseStatus
from redteam_ai_toolkit.web import create_server, handle_chat_message, set_freeze_state, stop_engagement_actions


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("Tool integration test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32", "::1"]
    save_engagement(tmp_path, engagement)
    return LiveTools(tmp_path)


@pytest.fixture
def http_origin():
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            requests.append(self.path)
            self.send_response(302)
            self.send_header("Location", "http://192.0.2.1/out-of-scope")
            self.send_header("Set-Cookie", "session=do-not-record")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1], requests
    server.shutdown()
    server.server_close()
    thread.join(3)


def wait_status(lab, job_id, statuses, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = lab.get(job_id)
        if job["status"] in statuses:
            return job
        time.sleep(0.02)
    pytest.fail(f"Expected {statuses}; last state: {lab.get(job_id)}")


def test_real_tcp_result_updates_inventory_and_keeps_existing_tests(lab, http_origin):
    port, _ = http_origin
    job = lab.prepare("tcp-connect", target="127.0.0.1", ports=str(port))
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result
    assert result["result"]["ports"][0]["state"] == "open"
    engagement = load_engagement(lab.workspace)
    assert engagement.attack_surface.assets[0].services[0].port == port
    assert engagement.attack_surface.assets[0].services[0].name == "unknown"
    assert engagement.evidence[-1].source == f"tool-run:{job['id']}"
    artifact = engagement.evidence_artifacts[-1]
    assert artifact.sha256 == hashlib.sha256(Path(artifact.path).read_bytes()).hexdigest()
    engagement.test_cases[0].status = TestCaseStatus.PASSED
    original = [item.to_json() for item in engagement.test_cases]
    save_engagement(lab.workspace, engagement)
    second = lab.prepare("tcp-connect", target="127.0.0.1", ports=str(port))
    lab.start(second["id"], background=False)
    updated = load_engagement(lab.workspace)
    assert [item.to_json() for item in updated.test_cases] == original
    assert len(updated.attack_surface.assets[0].services) == 1


def test_real_http_does_not_follow_redirect_or_save_cookies(lab, http_origin, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://192.0.2.2:9999")
    port, requests = http_origin
    job = lab.prepare("http-inspect", target=f"http://127.0.0.1:{port}")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result
    assert requests == ["/"]
    assert result["result"]["status"] == 302
    assert result["result"]["headers"]["x-content-type-options"] == "nosniff"
    assert "do-not-record" not in json.dumps(result)
    assert "x-content-type-options" not in result["result"]["missing_headers"]


def test_real_tls_records_untrusted_certificate_without_claiming_trust(lab, tmp_path):
    openssl = shutil.which("openssl") or "C:/Program Files/Git/usr/bin/openssl.exe"
    if not Path(openssl).is_file():
        pytest.skip("OpenSSL is required only to generate the local TLS test certificate.")
    cert_file, key_file = tmp_path / "test.pem", tmp_path / "test-key.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key_file),
                    "-out", str(cert_file), "-days", "1", "-subj", "/CN=Loopback-test",
                    "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True, timeout=10)
    certificate = ssl.PEM_cert_to_DER_cert(cert_file.read_text(encoding="utf-8"))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    listener.settimeout(4)
    port = listener.getsockname()[1]
    errors = []

    def serve():
        try:
            for _ in range(2):
                raw, _ = listener.accept()
                try:
                    with context.wrap_socket(raw, server_side=True):
                        pass
                except (ssl.SSLError, ConnectionAbortedError, ConnectionResetError):
                    raw.close()  # Expected for the first, verifying connection.
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        job = lab.prepare("tls-inspect", target="127.0.0.1", port=port)
        result = lab.start(job["id"], background=False)
        assert result["status"] == "completed", result
        assert result["result"]["certificate_verified"] is False
        assert result["result"]["verification_error"]
        assert result["result"]["certificate_sha256"] == hashlib.sha256(certificate).hexdigest()
        assert result["result"]["protocol"] in {"TLSv1.2", "TLSv1.3"}
    finally:
        thread.join(5)
        listener.close()
    assert not errors


@pytest.mark.parametrize("target", ["localhost", "127.0.0.1/24", "127.0.0.1 -p 1", "0.0.0.0", "224.0.0.1"])
def test_rejects_nonliteral_or_unsafe_tcp_targets(lab, target):
    with pytest.raises(ValueError):
        lab.prepare("tcp-connect", target=target)


@pytest.mark.parametrize("target", ["http://localhost", "http://user:password@127.0.0.1", "http://127.0.0.1/delete", "http://127.0.0.1/?delete=true", "ftp://127.0.0.1"])
def test_http_accepts_only_ip_origins(lab, target):
    with pytest.raises(ValueError):
        lab.prepare("http-inspect", target=target)


def test_scope_allowlist_blocklist_and_flags_checked_at_start(lab):
    with pytest.raises(PermissionError, match="outside"):
        lab.prepare("tcp-connect", target="192.0.2.1")
    job = lab.prepare("tcp-connect", target="127.0.0.1")
    for field, value in [("blocklist", ["127.0.0.0/8"]), ("blocklist", ["tcp-connect"]), ("allowlist", ["http-inspect"]), ("allow_tool_execution", False), ("allow_network_actions", False)]:
        edited = load_engagement(lab.workspace)
        original = getattr(edited.agent_controls, field)
        setattr(edited.agent_controls, field, value)
        save_engagement(lab.workspace, edited)
        with pytest.raises(PermissionError):
            lab.start(job["id"], background=False)
        # A refused start saves nothing, so this copy is still the current one.
        setattr(edited.agent_controls, field, original)
        save_engagement(lab.workspace, edited)
    edited.rules_of_engagement.allowed_assets = []
    save_engagement(lab.workspace, edited)
    with pytest.raises(PermissionError, match="outside"):
        lab.start(job["id"], background=False)


def test_admin_required_and_run_cannot_replay(lab, tmp_path):
    source = tmp_path / "example.txt"
    source.write_text("example", encoding="utf-8")
    job = lab.prepare("file-hash", path=str(source))
    engagement = load_engagement(lab.workspace)
    engagement.operator = "Other operator"
    save_engagement(lab.workspace, engagement)
    with pytest.raises(PermissionError, match="Admin"):
        lab.start(job["id"], background=False)
    engagement.operator = "Avery"
    save_engagement(lab.workspace, engagement)
    assert lab.start(job["id"], background=False)["status"] == "completed"
    with pytest.raises(ValueError, match="replayed"):
        lab.start(job["id"], background=False)


def test_snapshot_cannot_change_after_review_and_tampering_fails(lab, tmp_path):
    source = tmp_path / "original.txt"
    source.write_bytes(b"approved bytes")
    job = lab.prepare("file-hash", path=str(source))
    source.write_bytes(b"new bytes")
    result = lab.start(job["id"], background=False)
    assert result["result"]["input_sha256"] == hashlib.sha256(b"approved bytes").hexdigest()
    job = lab.prepare("file-hash", path=str(source))
    (lab._path(job["id"]).parent / "input.bin").write_bytes(b"tampered")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed"
    assert "integrity" in result["error"]


def test_import_is_transactional_and_report_is_real_file(lab, tmp_path):
    source = tmp_path / "nmap.xml"
    source.write_text('<nmaprun><host><address addr="127.0.0.1"/><ports><port portid="443" protocol="tcp"><state state="open"/><service name="https"/></port></ports></host></nmaprun>', encoding="utf-8")
    job = lab.prepare("nmap", "import", path=str(source))
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result
    assert result["result"]["import_summary"]["services_added"] == 1
    job = lab.prepare("report-builder")
    result = lab.start(job["id"], background=False)
    assert "Tool integration test" in Path(result["result"]["report_path"]).read_text(encoding="utf-8")
    before = load_engagement(lab.workspace)
    source = tmp_path / "bad.jsonl"
    source.write_text('{"template-id":"one"}\nINVALID', encoding="utf-8")
    job = lab.prepare("nuclei", "import", path=str(source))
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed"
    after = load_engagement(lab.workspace)
    assert after.attack_surface.to_json() == before.attack_surface.to_json()
    assert len(after.evidence) == len(before.evidence)


def test_freeze_pauses_before_next_probe_resume_continues(lab, http_origin, monkeypatch):
    port, _ = http_origin
    original = socket.create_connection
    calls = []

    def connect(address, **kwargs):
        calls.append(address)
        result = original(address, **kwargs)
        if len(calls) == 1:
            set_freeze_state(lab.workspace, True)
        return result

    monkeypatch.setattr(socket, "create_connection", connect)
    job = lab.prepare("tcp-connect", target="127.0.0.1", ports=f"{port},{port + 1 if port < 65535 else port - 1}")
    lab.start(job["id"])
    wait_status(lab, job["id"], {"paused"})
    assert len(calls) == 1
    set_freeze_state(lab.workspace, False)
    result = wait_status(lab, job["id"], {"completed", "failed"})
    assert result["status"] == "completed", result
    assert len(calls) == 2


def test_stop_cancels_paused_run_and_never_publishes_inventory(lab, http_origin, monkeypatch):
    port, _ = http_origin
    original = socket.create_connection

    def connect(address, **kwargs):
        result = original(address, **kwargs)
        set_freeze_state(lab.workspace, True)
        return result

    monkeypatch.setattr(socket, "create_connection", connect)
    job = lab.prepare("tcp-connect", target="127.0.0.1", ports=str(port))
    lab.start(job["id"])
    wait_status(lab, job["id"], {"paused"})
    stop_engagement_actions(lab.workspace)
    result = wait_status(lab, job["id"], {"cancelled"})
    assert result["status"] == "cancelled"
    engagement = load_engagement(lab.workspace)
    assert engagement.agent_controls.stopped
    assert not engagement.attack_surface.assets
    assert not engagement.evidence
    assert result["result"]["ports"][0]["state"] == "open"


def test_restart_marks_orphaned_run_interrupted(lab):
    job = lab.prepare("report-builder")
    job["status"] = "running"
    lab._save(job)
    lab.recover_interrupted()
    assert lab.get(job["id"])["status"] == "interrupted"


def test_stop_interrupts_an_http_server_that_never_finishes_headers(lab):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    received = threading.Event()
    release = threading.Event()

    def serve():
        with listener.accept()[0] as connection:
            connection.recv(8192)
            connection.sendall(b"HTTP/1.1 200 OK\r\nX-Incomplete: ")
            received.set()
            release.wait(5)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        job = lab.prepare("http-inspect", target=f"http://127.0.0.1:{listener.getsockname()[1]}")
        lab.start(job["id"])
        assert received.wait(3)
        stop_engagement_actions(lab.workspace)
        result = wait_status(lab, job["id"], {"cancelled"}, timeout=2)
        assert result["status"] == "cancelled"
        assert not load_engagement(lab.workspace).evidence
    finally:
        release.set()
        thread.join(3)
        listener.close()


def test_ipv4_mapped_ipv6_cannot_bypass_ipv4_blocklist(lab):
    engagement = load_engagement(lab.workspace)
    engagement.rules_of_engagement.allowed_assets.append("::/0")
    engagement.agent_controls.blocklist.append("127.0.0.0/8")
    save_engagement(lab.workspace, engagement)
    with pytest.raises(PermissionError, match="blocklisted"):
        lab.prepare("tcp-connect", target="::ffff:127.0.0.1")


def test_managed_subprocess_is_killed_on_stop_without_import(lab, monkeypatch):
    # Exercise the process lifecycle with a real child, not an installed Nmap claim.
    python = Binary(sys.executable, ("--version",), r"Python \d")
    sleeper = ProcessSpec(("-c", "import time; time.sleep(30)"), binary=python, timeout=60)
    monkeypatch.setitem(adapters.registry(), ("nmap", "run"),
                        replace(adapters.adapter("nmap", "run"), processes=lambda job: (sleeper,)))
    started = threading.Event()
    processes = []
    original = subprocess.Popen

    def popen(*args, **kwargs):
        process = original(*args, **kwargs)
        processes.append(process)
        started.set()
        return process

    monkeypatch.setattr(subprocess, "Popen", popen)
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    lab.start(job["id"])
    assert started.wait(3)
    stop_engagement_actions(lab.workspace)
    result = wait_status(lab, job["id"], {"cancelled"})
    assert result["status"] == "cancelled"
    assert processes[0].poll() is not None
    assert not load_engagement(lab.workspace).evidence


def test_nmap_arguments_cannot_include_scripts_or_unscoped_options(lab, monkeypatch):
    monkeypatch.setattr(LocalExecutor, "find", lambda self, binary: sys.executable)
    job = lab.prepare("nmap", target="127.0.0.1", ports="443,80")
    (argv,) = job["argv"]
    assert argv[1:4] == ["-sT", "-Pn", "-n"]
    assert "--script" not in argv
    assert argv[-1] == "127.0.0.1"
    with pytest.raises(ValueError, match="Unknown tool options"):
        lab.prepare("nmap", target="127.0.0.1", extra_args="--script anything")


def test_chat_cli_share_real_runtime_and_failures_return_nonzero(lab, tmp_path, capsys):
    source = tmp_path / "evidence.txt"
    source.write_text("real evidence", encoding="utf-8")
    response = handle_chat_message(lab.workspace, '/prepare-tool file-hash ' + json.dumps({"path": str(source)}))
    job = lab.list()[0]
    assert response.mode == "tool-prepared"
    assert main(["start", str(lab.workspace), job["id"]]) == 0
    capsys.readouterr()
    assert main(["start", str(lab.workspace), job["id"]]) == 1
    assert "replayed" in capsys.readouterr().out
    assert handle_chat_message(lab.workspace, f"/tool-status {job['id']}").mode == "tool-status"


def test_capabilities_do_not_claim_missing_binary_or_manual_tool_runs(monkeypatch):
    # With no binary on PATH, every process run is reported not ready; its declared actions stay listed.
    monkeypatch.setattr("redteam_ai_toolkit.executors.shutil.which", lambda name: None)
    for tool in adapters.catalog():
        capability = tool_capability(tool.name)
        assert capability["declared"] and set(capability["declared"]) <= {"run", "import"}, tool.name
        assert sorted(capability["actions"]) == sorted(capability["declared"]), tool.name
        run = adapters.registry().get((tool.name, "run"))
        if run is not None and run.processes is not None:
            assert capability["run_ready"] is False and capability["local_run_ready"] is False, tool.name
            assert "needs" in capability["status"], tool.name
    assert tool_capability("tcp-connect")["run_ready"] is True
    assert tool_capability("scoutsuite")["actions"] == ["run"]
    assert tool_capability("scoutsuite")["run_ready"] is False


def test_openapi_requires_valid_inventory_asset(lab, tmp_path):
    source = tmp_path / "openapi.json"
    source.write_text('{"paths":{"/health":{"get":{}}}}', encoding="utf-8")
    with pytest.raises(ValueError, match="asset"):
        lab.prepare("openapi-parser", "import", path=str(source))
    engagement = load_engagement(lab.workspace)
    engagement.attack_surface.assets.append(Asset("AST-0001", "Test API", AssetType.API, "127.0.0.1"))
    save_engagement(lab.workspace, engagement)
    job = lab.prepare("openapi-parser", "import", path=str(source), asset_id="AST-0001")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result
    assert load_engagement(lab.workspace).attack_surface.assets[0].endpoints[0].path == "/health"


def test_served_api_prepares_executes_polls_and_downloads_real_result(lab, tmp_path):
    dist = tmp_path / "ui-dist"
    dist.mkdir()
    (dist / "index.html").write_text('<div id="root" data-test="console-index"></div>', encoding="utf-8")
    server = create_server(lab.workspace, "127.0.0.1", 0, static_dir=dist)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def request(method, path, payload=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            sent = {"Content-Type": "application/json", "X-RedTeam-Token": server.session_token, **(headers or {})}
            connection.request(method, path, body=json.dumps(payload) if payload is not None else None, headers=sent)
            response = connection.getresponse()
            return response.status, response.read().decode("utf-8")
        finally:
            connection.close()

    try:
        status, body = request("GET", "/")
        assert status == 200 and 'data-test="console-index"' in body
        status, body = request("GET", "/api/engagement")
        assert status == 200
        assert any(tool["name"] == "tcp-connect" and tool["runtime"]["run_ready"] for tool in json.loads(body)["tools"])
        status, body = request("POST", "/api/tool-prepare", {"tool": "tcp-connect", "options": {"target": "127.0.0.1", "ports": str(port)}})
        assert status == 200, body
        job = json.loads(body)["job"]
        assert request("POST", "/api/tool-start", {"id": job["id"]})[0] == 200
        completed = wait_status(lab, job["id"], {"completed", "failed"})
        assert completed["status"] == "completed", completed
        status, body = request("GET", "/api/tool-runs")
        assert json.loads(body)["runs"][0]["status"] == "completed"
        status, body = request("GET", f"/api/tool-file?run={job['id']}&file=result.json")
        assert status == 200 and json.loads(body)["ports"][0]["state"] == "open"
        assert request("GET", f"/api/tool-file?run={job['id']}&file=../../engagement.json")[0] == 404
        assert request("POST", "/api/tool-start", {"id": job["id"]})[0] == 400
        assert request("POST", "/api/tool-prepare", {"tool": "report-builder"}, {"Origin": "http://unrelated.example"})[0] == 400
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)


def _surface(lab):
    return load_engagement(lab.workspace).attack_surface


def test_import_publishes_no_asset_service_or_note_outside_the_typed_scope(lab, tmp_path):
    engagement = load_engagement(lab.workspace)
    engagement.attack_surface.assets.append(Asset("AST-0001", "Manual", AssetType.HOST, "198.51.100.7"))
    save_engagement(lab.workspace, engagement)
    source = tmp_path / "nmap.xml"
    source.write_text(
        '<nmaprun>'
        '<host><address addr="203.0.113.9"/><ports><port portid="22" protocol="tcp"><state state="open"/></port></ports></host>'
        '<host><address addr="198.51.100.7"/><ports><port portid="80" protocol="tcp"><state state="open"/></port></ports></host>'
        '<host><address addr="127.0.0.1"/><ports><port portid="443" protocol="tcp"><state state="open"/></port></ports></host>'
        '</nmaprun>', encoding="utf-8")
    result = lab.start(lab.prepare("nmap", "import", path=str(source))["id"], background=False)
    assert result["status"] == "completed", result
    surface = _surface(lab)
    assert [(asset.id, asset.address) for asset in surface.assets] == [("AST-0001", "198.51.100.7"), ("AST-0002", "127.0.0.1")]
    assert surface.assets[0].services == [] and [item.port for item in surface.assets[1].services] == [443]
    assert result["result"]["dropped_outside_targets"] == 3
    # What was dropped stays in the run's raw input.
    assert "203.0.113.9" in (lab._path(result["id"]).parent / "input.xml").read_text(encoding="utf-8")

    source = tmp_path / "nuclei.jsonl"
    source.write_text("\n".join(json.dumps(row) for row in (
        {"template-id": "hostile", "matched-at": "http://unrelated.example/admin", "info": {"severity": "high"}},
        {"template-id": "hostile-ip", "matched-at": "203.0.113.9:443", "info": {"severity": "high"}},
        {"template-id": "kept", "matched-at": "http://127.0.0.1:8080/login", "info": {"severity": "low"}},
    )), encoding="utf-8")
    result = lab.start(lab.prepare("nuclei", "import", path=str(source))["id"], background=False)
    assert result["status"] == "completed", result
    notes = _surface(lab).discovery_notes
    assert [(note.id, note.title) for note in notes] == [("DSC-0001", "Nuclei kept")]
    assert result["result"]["dropped_outside_targets"] == 2
    assert not any("unrelated.example" in note.detail or "203.0.113.9" in note.detail for note in notes)


def test_domain_scope_keeps_its_subdomain_notes_and_drops_other_names(lab, tmp_path):
    engagement = load_engagement(lab.workspace)
    engagement.rules_of_engagement.allowed_assets = ["domain:lab.example"]
    save_engagement(lab.workspace, engagement)
    source = tmp_path / "nuclei.jsonl"
    rows = {"www": "https://www.lab.example/login", "apex": "lab.example:443", "suffix": "https://lab.example.evil.test/",
            "lookalike": "https://notlab.example/", "address": "http://127.0.0.1/"}
    source.write_text("\n".join(json.dumps({"template-id": name, "matched-at": url}) for name, url in rows.items()),
                      encoding="utf-8")
    result = lab.start(lab.prepare("nuclei", "import", path=str(source))["id"], background=False)
    assert result["status"] == "completed", result
    assert [note.title for note in _surface(lab).discovery_notes] == ["Nuclei www", "Nuclei apex"]
    assert result["result"]["dropped_outside_targets"] == 3


def test_run_without_network_targets_keeps_no_network_inventory(lab):
    engagement = load_engagement(lab.workspace)
    before = copy.deepcopy(engagement.attack_surface)
    engagement.attack_surface.assets.append(Asset("AST-0001", "Reported", AssetType.HOST, "127.0.0.1"))
    seen = DiscoveryNote("DSC-0001", "Seen 127.0.0.1", "A host was named.")
    scanned = DiscoveryNote("DSC-0002", "Image scanned", "No host named.")
    engagement.attack_surface.discovery_notes += [seen, scanned]
    provenance = Provenance()
    provenance.anchor(seen, [Target(TargetKind.IP, "127.0.0.1")])
    provenance.anchor(scanned, [Target(TargetKind.PATH, "/data/app")])
    assert LiveTools._confine(engagement, before, [Target(TargetKind.PATH, "/data")], provenance) == (2, 0)
    assert engagement.attack_surface.assets == []
    assert [(note.id, note.title) for note in engagement.attack_surface.discovery_notes] == [("DSC-0001", "Image scanned")]


def _probe_surface(lab, address="192.0.2.5"):
    """Review finding RT-05, probe: an in-scope asset carrying an outside name in its service and an outside host:port note.

    The first three notes are anchored as the note helper anchors them; the last three carry no recorded anchor,
    two of them only tags shaped like the old anchor tags.
    """
    engagement = load_engagement(lab.workspace)
    before = copy.deepcopy(engagement.attack_surface)
    surface = engagement.attack_surface
    surface.assets.append(Asset("AST-0001", f"Host {address}", AssetType.HOST, address,
                                services=[Service("https", "tcp", 443, product="outside.example"),
                                          Service("ssh", "tcp", 22, product="OpenSSH 9.6p1")],
                                endpoints=[Endpoint("http://outside.example/admin"), Endpoint("//outside.example/x"),
                                           Endpoint("/login.php")]))
    anchored = [DiscoveryNote("DSC-0001", "Open service", "Answered at outside.md:443."),
                DiscoveryNote("DSC-0002", "Report", "Saw report.json on the host."),
                DiscoveryNote("DSC-0003", "Anchored and clean", f"Answered at {address}:443.")]
    surface.discovery_notes += [
        *anchored,
        DiscoveryNote("DSC-0004", "No anchor", f"Answered at {address}:443."),
        DiscoveryNote("DSC-0005", "Anchor-shaped tag", "Answered.", tags=[f"anchor:ip:{address}"]),
        DiscoveryNote("DSC-0006", "Malformed anchor", "Answered.", tags=["anchor:ip:not-an-ip"]),
    ]
    provenance = Provenance()
    for note in anchored:
        provenance.anchor(note, [Target(TargetKind.IP, address)])
    return engagement, before, provenance


def test_rt05_probe_publishes_no_outside_name_and_counts_each_drop(lab):
    engagement, before, provenance = _probe_surface(lab)
    dropped, redacted = LiveTools._confine(engagement, before, [Target(TargetKind.IP, "192.0.2.5")], provenance)
    (asset,) = engagement.attack_surface.assets
    assert [(item.port, item.product) for item in asset.services] == [(443, OUTSIDE), (22, "OpenSSH 9.6p1")]
    assert [item.path for item in asset.endpoints] == ["/login.php"]
    assert [(note.id, note.detail) for note in engagement.attack_surface.discovery_notes] == [
        ("DSC-0001", f"Answered at {OUTSIDE}:443."), ("DSC-0002", f"Saw {OUTSIDE} on the host."),
        ("DSC-0003", "Answered at 192.0.2.5:443.")]
    assert "outside." not in json.dumps(engagement.attack_surface.to_json())
    assert "report.json" not in json.dumps(engagement.attack_surface.to_json())
    # Dropped: two endpoints whose path leaves the asset and three notes without a recorded anchor, even the one
    # whose tag names the in-scope address.
    assert (dropped, redacted) == (5, 3)


def test_in_scope_product_strings_are_kept_and_only_their_host_shaped_words_redacted(lab):
    engagement = load_engagement(lab.workspace)
    before = copy.deepcopy(engagement.attack_surface)
    surface = engagement.attack_surface
    surface.assets.append(Asset("AST-0001", "Host 192.0.2.5", AssetType.HOST, "192.0.2.5",
                                services=[Service("http", "tcp", 80, product="Next.js 14"),
                                          Service("http", "tcp", 8080, product="Apache httpd 2.4.41")]))
    surface.discovery_notes += [
        DiscoveryNote("DSC-0001", "Stack", "Powered by ASP.NET, e.g. file.txt"),
        DiscoveryNote("DSC-0002", "Link", "Links to https://outside.example/a and 203.0.113.9:8443 and 192.0.2.5.",
                      tags=["outside.example"]),
    ]
    provenance = Provenance()
    for note in surface.discovery_notes:
        provenance.anchor(note, [Target(TargetKind.IP, "192.0.2.5")])
    dropped, redacted = LiveTools._confine(engagement, before, [Target(TargetKind.IP, "192.0.2.5")], provenance)
    (asset,) = surface.assets
    # "Next.js", "ASP.NET" and "file.txt" could name hosts, so they are redacted; the objects and the rest stay.
    assert [item.product for item in asset.services] == [f"{OUTSIDE} 14", "Apache httpd 2.4.41"]
    assert [note.detail for note in surface.discovery_notes] == [
        f"Powered by {OUTSIDE}, e.g. {OUTSIDE}",
        f"Links to https://{OUTSIDE}/a and {OUTSIDE}:8443 and 192.0.2.5."]
    assert surface.discovery_notes[1].tags == [OUTSIDE]
    assert (dropped, redacted) == (0, 6)


def test_redaction_leaves_text_the_run_did_not_write(lab):
    engagement = load_engagement(lab.workspace)
    engagement.attack_surface.assets.append(Asset("AST-0001", "Operator notes", AssetType.HOST, "192.0.2.5",
                                                  notes="Owner said see wiki.example"))
    before = copy.deepcopy(engagement.attack_surface)
    engagement.attack_surface.assets[0].services.append(Service("ssh", "tcp", 22, product="OpenSSH outside.example"))
    assert LiveTools._confine(engagement, before, [Target(TargetKind.IP, "192.0.2.5")], Provenance()) == (0, 1)
    (asset,) = engagement.attack_surface.assets
    assert asset.notes == "Owner said see wiki.example" and asset.services[0].product == f"OpenSSH {OUTSIDE}"


def test_import_run_reports_the_redaction_count(lab, tmp_path):
    source = tmp_path / "nuclei.jsonl"
    source.write_text(json.dumps({"template-id": "outside.example", "matched-at": "http://127.0.0.1/x",
                                  "info": {"severity": "low"}}), encoding="utf-8")
    result = lab.start(lab.prepare("nuclei", "import", path=str(source))["id"], background=False)
    assert result["status"] == "completed", result
    # The template name is in the note's title and its detail.
    assert result["result"]["redacted_outside_targets"] == 2 and "dropped_outside_targets" not in result["result"]
    assert "outside.example" not in json.dumps(_surface(lab).to_json())
    assert len(_surface(lab).discovery_notes) == 1


def test_ffuf_absolute_url_to_another_host_is_refused_not_turned_into_a_path(lab, tmp_path):
    engagement = load_engagement(lab.workspace)
    engagement.attack_surface.assets.append(Asset("AST-0001", "Lab web", AssetType.HOST, "127.0.0.1"))
    save_engagement(lab.workspace, engagement)
    source = tmp_path / "ffuf.json"
    source.write_text(json.dumps({"results": [
        {"url": "http://127.0.0.1:8080/login", "status": 200},
        {"url": "http://outside.example/admin", "status": 200},
        {"url": "http://192.0.2.9:8080/admin", "status": 200},
        {"url": "//outside.example/admin", "status": 200},
    ]}), encoding="utf-8")
    result = lab.start(lab.prepare("ffuf", "import", path=str(source), asset_id="AST-0001")["id"], background=False)
    assert result["status"] == "completed", result
    assert [item.path for item in _surface(lab).assets[0].endpoints] == ["/login"]
    assert result["result"]["import_summary"] == {"endpoints_added": 1}
    assert result["result"]["dropped_outside_targets"] == 3


def test_import_onto_an_asset_outside_the_scope_publishes_nothing(lab, tmp_path):
    engagement = load_engagement(lab.workspace)
    engagement.attack_surface.assets.append(Asset("AST-0001", "Manual", AssetType.HOST, "198.51.100.7"))
    save_engagement(lab.workspace, engagement)
    source = tmp_path / "openapi.json"
    source.write_text('{"paths":{"/health":{"get":{}},"/users":{"post":{}}}}', encoding="utf-8")
    result = lab.start(lab.prepare("openapi-parser", "import", path=str(source), asset_id="AST-0001")["id"],
                       background=False)
    assert result["status"] == "completed", result
    assert _surface(lab).assets[0].endpoints == []
    assert result["result"]["dropped_outside_targets"] == 2
