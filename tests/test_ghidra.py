import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from redteam_ai_toolkit import ghidra, mcp_server
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.storage import engagement_transaction

SEEN: list[dict] = []
JOBS = {"n": 0}


class _Sidecar(BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass

    def _send(self, payload, code=200):
        raw = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parts = urlsplit(self.path)
        SEEN.append({"method": "GET", "path": parts.path, "query": parse_qs(parts.query),
                     "auth": self.headers.get("Authorization", "")})
        if parts.path == "/status":
            self._send({"health": "ok", "version": "11.4", "capabilities": ["decompile", "strings", "attack-surface"]})
        elif parts.path == "/jobs/job_int":
            self._send({"job_id": "job_int", "status": "interrupted"})
        elif parts.path == "/jobs/job_big/strings":
            self._send({"strings": ["A" * 100] * 2000})
        elif parts.path.endswith("/attack-surface"):
            self._send({"functions": [{"address": "0x401000", "score": 91, "band": "critical", "category": "memory-safety"}]})
        elif parts.path.endswith("/decompile"):
            self._send({"address": parts.path.split("/")[-2], "pseudocode": "int main(void) { return 0; }"})
        elif parts.path == "/jobs/missing":
            self._send({"error": "no such job"}, 404)
        else:
            self._send({"job_id": parts.path.split("/")[2], "status": "done", "path": parts.path})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        JOBS["n"] += 1
        SEEN.append({"method": "POST", "path": self.path, "bytes": len(body), "name": self.headers.get("X-Filename"),
                     "auth": self.headers.get("Authorization", "")})
        self._send({"job_id": f"job_{JOBS['n']}", "status": "queued"})


@pytest.fixture()
def sidecar(monkeypatch):
    SEEN.clear()
    JOBS["n"] = 0
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Sidecar)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setenv(ghidra.ENV_URL, f"http://127.0.0.1:{httpd.server_address[1]}")
    monkeypatch.delenv(ghidra.ENV_TOKEN, raising=False)
    yield httpd
    httpd.shutdown()


@pytest.fixture()
def ws(tmp_path):
    assert main(["init-engagement", str(tmp_path), "--name", "Demo", "--operator", "analyst"]) == 0
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "target.elf").write_bytes(b"\x7fELF" + b"\x00" * 100)
    return tmp_path


def test_not_configured_is_a_plain_error(monkeypatch):
    monkeypatch.delenv(ghidra.ENV_URL, raising=False)
    with pytest.raises(ghidra.GhidraError, match="not configured"):
        ghidra.status()
    monkeypatch.setenv(ghidra.ENV_URL, "ftp://x")
    with pytest.raises(ghidra.GhidraError, match="http"):
        ghidra.status()
    monkeypatch.setenv(ghidra.ENV_URL, "http://user:pw@x:1")
    with pytest.raises(ghidra.GhidraError):
        ghidra.status()


def test_status_and_bearer_token(sidecar, monkeypatch):
    monkeypatch.setenv(ghidra.ENV_TOKEN, "s3cret")
    assert ghidra.status()["health"] == "ok"
    assert SEEN[-1]["auth"] == "Bearer s3cret"


def test_analyze_uploads_once_per_call_and_names_the_file(sidecar, ws):
    first = ghidra.analyze(ws, "bin/target.elf")
    second = ghidra.analyze(ws, "bin/target.elf")
    assert first == {"job_id": "job_1", "status": "queued", "file": "target.elf", "bytes": 104}
    assert second["job_id"] == "job_2"  # the same file twice is two jobs
    assert [item["bytes"] for item in SEEN if item["method"] == "POST"] == [104, 104]
    assert SEEN[0]["name"] == "target.elf"


@pytest.mark.parametrize("path", ["/etc/passwd", "../x", "bin/../../x", "", "bin", "bin/missing.elf", "bin/\x00x"])
def test_artifact_paths_are_confined(sidecar, ws, path):
    with pytest.raises(ghidra.GhidraError):
        ghidra.analyze(ws, path)
    assert not [item for item in SEEN if item["method"] == "POST"]


def test_a_symlink_out_of_the_workspace_is_refused(sidecar, ws, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "secret.bin"
    outside.write_bytes(b"x" * 10)
    (ws / "link.bin").symlink_to(outside)
    with pytest.raises(ghidra.GhidraError, match="outside"):
        ghidra.analyze(ws, "link.bin")


def test_empty_and_oversize_artifacts_are_refused(sidecar, ws, monkeypatch):
    (ws / "empty.bin").write_bytes(b"")
    with pytest.raises(ghidra.GhidraError, match="between 1 byte"):
        ghidra.analyze(ws, "empty.bin")
    monkeypatch.setattr(ghidra, "MAX_ARTIFACT", 50)
    with pytest.raises(ghidra.GhidraError, match="between 1 byte"):
        ghidra.analyze(ws, "bin/target.elf")


def test_a_stopped_engagement_refuses_to_upload(sidecar, ws):
    with engagement_transaction(ws) as live:
        live.agent_controls.stopped = True
    with pytest.raises(ghidra.GhidraError, match="stopped"):
        ghidra.analyze(ws, "bin/target.elf")


def test_job_ids_and_addresses_are_validated_before_the_url(sidecar):
    for bad in ("../x", "a/b", "", "x" * 65, "a b"):
        with pytest.raises(ghidra.GhidraError):
            ghidra.job(bad)
    with pytest.raises(ghidra.GhidraError, match="hexadecimal"):
        ghidra.decompile("job_1", "main; rm")
    assert not SEEN
    out = ghidra.decompile("job_1", "401000")
    assert SEEN[-1]["path"] == "/jobs/job_1/functions/0x401000/decompile" and "pseudocode" in out


def test_interrupted_jobs_say_to_upload_again(sidecar):
    assert "Upload the artifact again" in ghidra.job("job_int")["note"]


def test_query_parameters_are_passed_and_bounded(sidecar):
    ghidra.strings("job_1", min_length=8, limit=20)
    assert SEEN[-1]["query"] == {"min_length": ["8"], "limit": ["20"]}
    ghidra.functions("job_1", query="parse", offset=10)
    assert SEEN[-1]["query"] == {"query": ["parse"], "offset": ["10"]}
    with pytest.raises(ghidra.GhidraError):
        ghidra.strings("job_1", min_length=0)
    with pytest.raises(ghidra.GhidraError):
        ghidra.functions("job_1", limit=True)
    with pytest.raises(ghidra.GhidraError, match="band"):
        ghidra.attack_surface("job_1", band="urgent")


def test_attack_surface_carries_the_prior_note(sidecar):
    out = ghidra.attack_surface("job_1", band="critical", min_score=50, limit=5)
    assert out["functions"][0]["score"] == 91 and "never proves" in out["note"]
    assert SEEN[-1]["query"] == {"band": ["critical"], "min_score": ["50"], "limit": ["5"]}


def test_big_answers_are_clipped_with_a_note(sidecar):
    out = ghidra.strings("job_big")
    assert out["truncated"] is True and "Narrow the query" in out["note"] and len(out["partial_json"]) == ghidra.MAX_RESPONSE


def test_sidecar_errors_are_reported(sidecar):
    with pytest.raises(ghidra.GhidraError, match="404"):
        ghidra.job("missing")


def test_mcp_tool_scopes_and_calls(sidecar, ws):
    mcp_server.set_enabled(ws, True)
    read_token, _ = mcp_server.create_token(ws, "r", "read")
    control_token, _ = mcp_server.create_token(ws, "c", "control")

    def call(token, name, arguments):
        reply = mcp_server.handle(ws, method="POST", headers={"host": "127.0.0.1", "authorization": f"Bearer {token}"},
                                  body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                   "params": {"name": name, "arguments": arguments}}).encode(), remote="127.0.0.1")
        return reply.body

    names = {tool.name for tool in mcp_server.TOOLS if tool.name.startswith("ghidra_")}
    assert names == {"ghidra_status", "ghidra_analyze", "ghidra_job", "ghidra_functions", "ghidra_decompile",
                     "ghidra_strings", "ghidra_attack_surface"}
    assert {tool.name for tool in mcp_server.TOOLS if tool.name.startswith("ghidra_") and tool.scope == "control"} == {"ghidra_analyze"}
    assert "ghidra_analyze" in json.dumps(call(read_token, "ghidra_analyze", {"path": "bin/target.elf"}))  # refused, named
    assert not [item for item in SEEN if item["method"] == "POST"]
    ok = call(control_token, "ghidra_analyze", {"path": "bin/target.elf"})
    assert "job_1" in ok["result"]["content"][0]["text"]
    surface = call(read_token, "ghidra_attack_surface", {"job_id": "job_1", "band": "critical"})
    assert "0x401000" in surface["result"]["content"][0]["text"]


def test_cli_prints_json_and_reports_errors(sidecar, ws, capsys, monkeypatch):
    assert main(["ghidra-status"]) == 0
    assert '"health": "ok"' in capsys.readouterr().out
    assert main(["ghidra-analyze", str(ws), "bin/target.elf"]) == 0
    assert "job_1" in capsys.readouterr().out
    monkeypatch.delenv(ghidra.ENV_URL)
    with pytest.raises(SystemExit, match="not configured"):
        main(["ghidra-status"])
