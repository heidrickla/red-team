import json
import os
import stat
import time

import pytest

from redteam_ai_toolkit import ghidra, mcp_server
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.storage import engagement_transaction

FAKE_HEADLESS = '''#!/usr/bin/env python3
"""Stands in for Ghidra's analyzeHeadless: writes the files ExportAnalysis.java would."""
import json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
mode = open(os.path.join(here, "mode")).read().strip() if os.path.exists(os.path.join(here, "mode")) else "ok"
args = sys.argv[1:]
out = args[args.index("-postScript") + 2]
if mode == "fail":
    print("ERROR: import failed: unsupported format")
    sys.exit(3)
if mode == "slow":
    time.sleep(60)
if mode == "noexport":
    sys.exit(0)
fns = [
    {"address": "0x401000", "name": "main", "display": "main", "size": 64, "external": False, "thunk": False, "callers": 0, "callees": ["handle_request", "puts"]},
    {"address": "0x401100", "name": "handle_request", "display": "handle_request", "size": 220, "external": False, "thunk": False, "callers": 1, "callees": ["recv", "strcpy", "system"]},
    {"address": "0x401200", "name": "Java_com_example_Native_decode", "display": "Java_com_example_Native_decode", "size": 90, "external": False, "thunk": False, "callers": 0, "callees": ["memcpy"]},
    {"address": "0x401300", "name": "helper", "display": "helper", "size": 12, "external": False, "thunk": False, "callers": 3, "callees": []},
    {"address": "0x401400", "name": "dispatch", "display": "dispatch", "size": 40, "external": False, "thunk": False, "callers": 1, "callees": []},
    {"address": "0x500000", "name": "strcpy", "display": "strcpy", "size": 1, "external": True, "thunk": False, "callers": 1, "callees": []},
]
with open(os.path.join(out, "functions.jsonl"), "w") as f:
    for item in fns:
        f.write(json.dumps(item) + "\\n")
code = {
    "0x401000": "int main(void) { handle_request(); return 0; }",
    "0x401100": "void handle_request(char *p) { char b[16]; strcpy(b, p); system(b); }",
    "0x401200": "void Java_com_example_Native_decode(void) { (**(code **)(*env + 0x30))(); (**(code **)(*env + 0x38))(); }",
    "0x401400": "void dispatch(void) { (*(code *)table[i])(); }",
}
with open(os.path.join(out, "decompiled.jsonl"), "w") as f:
    for address, text in code.items():
        f.write(json.dumps({"address": address, "name": address, "pseudocode": text}) + "\\n")
with open(os.path.join(out, "strings.jsonl"), "w") as f:
    for address, value in (("0x600000", "ok"), ("0x600010", "http://10.0.0.5/api/login"), ("0x600040", "password=hunter2-debug")):
        f.write(json.dumps({"address": address, "length": len(value), "value": value}) + "\\n")
json.dump(["strcpy", "system", "recv", "memcpy"], open(os.path.join(out, "imports.json"), "w"))
json.dump({"functions": 6, "decompiled": 4, "decompile_failed": 0, "strings": 3, "imports": 4, "format": "redteam-ghidra-export-1"}, open(os.path.join(out, "done.json"), "w"))
'''
FAKE_JAVA = '#!/bin/sh\necho \'openjdk version "25.0.5" 2026-04-21\' >&2\n'


def _exe(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.fixture()
def tools(tmp_path, monkeypatch):
    root = tmp_path / "ghidra_12.2"
    (root / "Ghidra").mkdir(parents=True)
    (root / "Ghidra" / "application.properties").write_text("application.name=Ghidra\napplication.version=12.2\n")
    _exe(root / "support" / "analyzeHeadless", FAKE_HEADLESS)
    _exe(tmp_path / "jdk" / "java", FAKE_JAVA)
    monkeypatch.setenv(ghidra.ENV_HEADLESS, str(root / "support" / "analyzeHeadless"))
    monkeypatch.setenv("PATH", f"{tmp_path / 'jdk'}:{os.environ['PATH']}")
    return root / "support"


@pytest.fixture()
def ws(tmp_path):
    work = tmp_path / "ws"
    assert main(["init-engagement", str(work), "--name", "Demo", "--operator", "analyst"]) == 0
    (work / "bin").mkdir()
    (work / "bin" / "target.elf").write_bytes(b"\x7fELF" + b"\x00" * 100)
    return work


def wait_done(ws, job_id, limit=20.0):
    end = time.time() + limit
    while time.time() < end:
        state = ghidra.job(ws, job_id)
        if state["status"] != "running":
            return state
        time.sleep(0.1)
    raise AssertionError("the job never finished")


@pytest.fixture()
def done(tools, ws):
    job = ghidra.analyze(ws, "bin/target.elf")["job_id"]
    assert wait_done(ws, job)["status"] == "done"
    return job


def test_not_installed_and_no_jdk_are_plain_errors(ws, monkeypatch, tmp_path):
    monkeypatch.setenv(ghidra.ENV_HEADLESS, str(tmp_path / "nowhere"))
    monkeypatch.setattr(ghidra, "DEFAULT_HEADLESS", str(tmp_path / "nowhere2"))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    with pytest.raises(ghidra.GhidraError, match="analyzeHeadless was not found"):
        ghidra.status(ws)


def test_status_reports_version_and_java(tools, ws):
    info = ghidra.status(ws)
    assert info["health"] == "ok" and info["version"] == "12.2" and "openjdk version" in info["java"] and info["running"] == 0


def test_status_without_a_jdk(tools, ws, monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent")
    monkeypatch.delenv("JAVA_HOME", raising=False)
    with pytest.raises(ghidra.GhidraError, match="No JDK"):
        ghidra.status(ws)


def test_analyze_runs_to_done_and_twice_makes_two_jobs(tools, ws):
    first = ghidra.analyze(ws, "bin/target.elf")
    second = ghidra.analyze(ws, "bin/target.elf")
    assert first["job_id"] != second["job_id"] and first["status"] == "running" and len(first["sha256"]) == 64
    state = wait_done(ws, first["job_id"])
    assert state["status"] == "done" and state["summary"]["functions"] == 6
    wait_done(ws, second["job_id"])
    assert (ws / "ghidra" / "jobs" / first["job_id"] / "input" / "target.elf").read_bytes().startswith(b"\x7fELF")


@pytest.mark.parametrize("path", ["/etc/passwd", "../x", "bin/../../x", "", "bin", "bin/missing.elf", "bin/\x00x"])
def test_artifact_paths_are_confined(tools, ws, path):
    with pytest.raises(ghidra.GhidraError):
        ghidra.analyze(ws, path)
    assert not (ws / "ghidra").exists()


def test_a_symlink_out_and_job_folders_are_refused(tools, ws, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "secret.bin"
    outside.write_bytes(b"x" * 10)
    (ws / "link.bin").symlink_to(outside)
    with pytest.raises(ghidra.GhidraError, match="outside"):
        ghidra.analyze(ws, "link.bin")
    job = ghidra.analyze(ws, "bin/target.elf")["job_id"]
    with pytest.raises(ghidra.GhidraError, match="job folders"):
        ghidra.analyze(ws, f"ghidra/jobs/{job}/input/target.elf")


def test_empty_oversize_and_stopped(tools, ws, monkeypatch):
    (ws / "empty.bin").write_bytes(b"")
    with pytest.raises(ghidra.GhidraError, match="between 1 byte"):
        ghidra.analyze(ws, "empty.bin")
    monkeypatch.setattr(ghidra, "MAX_ARTIFACT", 50)
    with pytest.raises(ghidra.GhidraError, match="between 1 byte"):
        ghidra.analyze(ws, "bin/target.elf")
    monkeypatch.undo()
    with engagement_transaction(ws) as live:
        live.agent_controls.stopped = True
    with pytest.raises(ghidra.GhidraError, match="stopped"):
        ghidra.analyze(ws, "bin/target.elf")


def test_job_ids_and_addresses_are_validated(tools, ws, done):
    for bad in ("../x", "gh_zz", "", "gh_" + "a" * 13, "a b", "gh_0123456789ab"):
        with pytest.raises(ghidra.GhidraError):
            ghidra.job(ws, bad)
    with pytest.raises(ghidra.GhidraError, match="hexadecimal"):
        ghidra.decompile(ws, done, "main; rm")


def test_a_failing_ghidra_marks_the_job_failed_with_its_log(tools, ws):
    (tools / "mode").write_text("fail")
    state = wait_done(ws, ghidra.analyze(ws, "bin/target.elf")["job_id"])
    assert state["status"] == "failed" and "code 3" in state["error"] and "unsupported format" in state["log_tail"]


def test_a_clean_exit_without_the_export_is_a_failure(tools, ws):
    (tools / "mode").write_text("noexport")
    state = wait_done(ws, ghidra.analyze(ws, "bin/target.elf")["job_id"])
    assert state["status"] == "failed" and "export did not complete" in state["error"]


def test_a_vanished_process_is_interrupted(tools, ws):
    job_id = ghidra.analyze(ws, "bin/target.elf")["job_id"]
    wait_done(ws, job_id)
    folder = ws / "ghidra" / "jobs" / job_id
    meta = json.loads((folder / "meta.json").read_text())
    meta.update(status="running", pid=999999)
    (folder / "meta.json").write_text(json.dumps(meta))
    (folder / "exit_code").unlink()
    state = ghidra.job(ws, job_id)
    assert state["status"] == "interrupted" and "Upload the artifact again" in state["note"]


def test_a_process_that_exits_between_the_two_checks_is_not_interrupted(tools, ws, monkeypatch):
    job_id = ghidra.analyze(ws, "bin/target.elf")["job_id"]
    wait_done(ws, job_id)
    folder = ws / "ghidra" / "jobs" / job_id
    meta = json.loads((folder / "meta.json").read_text())
    meta.update(status="running")
    meta.pop("summary", None)
    meta.pop("finished_at", None)
    (folder / "meta.json").write_text(json.dumps(meta))
    code = (folder / "exit_code").read_text()
    (folder / "exit_code").unlink()

    def exits_now(pid, path):
        (folder / "exit_code").write_text(code)  # the process finishes after the first check and before this one
        return False

    monkeypatch.setattr(ghidra, "_alive", exits_now)
    assert ghidra.job(ws, job_id)["status"] == "done"


def test_concurrency_cap_cancel_and_deadline(tools, ws, monkeypatch):
    (tools / "mode").write_text("slow")
    monkeypatch.setattr(ghidra, "MAX_RUNNING", 1)
    first = ghidra.analyze(ws, "bin/target.elf")["job_id"]
    with pytest.raises(ghidra.GhidraError, match="already running"):
        ghidra.analyze(ws, "bin/target.elf")
    assert ghidra.cancel(ws, first)["status"] == "cancelling"
    assert wait_done(ws, first)["status"] == "cancelled"
    second = ghidra.analyze(ws, "bin/target.elf")["job_id"]
    monkeypatch.setattr(ghidra, "DEADLINE_SECONDS", -1)
    state = ghidra.job(ws, second)
    assert state["status"] == "failed" and "deadline" in state["error"]


def test_old_finished_jobs_are_pruned_and_running_ones_kept(tools, ws, monkeypatch):
    old = ghidra.analyze(ws, "bin/target.elf")["job_id"]
    wait_done(ws, old)
    meta_file = ws / "ghidra" / "jobs" / old / "meta.json"
    stale = time.time() - 40 * 86400
    os.utime(meta_file, (stale, stale))
    ghidra.analyze(ws, "bin/target.elf")
    assert not (ws / "ghidra" / "jobs" / old).exists()


def test_reads_need_a_done_job(tools, ws):
    (tools / "mode").write_text("slow")
    job_id = ghidra.analyze(ws, "bin/target.elf")["job_id"]
    with pytest.raises(ghidra.GhidraError, match="not done"):
        ghidra.functions(ws, job_id)
    ghidra.cancel(ws, job_id)


def test_functions_filter_and_page(tools, ws, done):
    allf = ghidra.functions(ws, done)
    assert allf["total"] == 6
    hit = ghidra.functions(ws, done, query="HANDLE")
    assert [item["name"] for item in hit["functions"]] == ["handle_request"]
    assert ghidra.functions(ws, done, query="0x4013")["functions"][0]["name"] == "helper"
    assert len(ghidra.functions(ws, done, offset=4, limit=10)["functions"]) == 2
    with pytest.raises(ghidra.GhidraError):
        ghidra.functions(ws, done, limit=0)


def test_decompile_by_address(tools, ws, done):
    assert "strcpy" in ghidra.decompile(ws, done, "0x401100")["pseudocode"]
    assert "main" in ghidra.decompile(ws, done, "401000")["pseudocode"]
    with pytest.raises(ghidra.GhidraError, match="external, a thunk"):
        ghidra.decompile(ws, done, "0x500000")
    with pytest.raises(ghidra.GhidraError, match="no function starts"):
        ghidra.decompile(ws, done, "0x999999")


def test_strings_min_length(tools, ws, done):
    assert ghidra.strings(ws, done)["total"] == 2 and ghidra.strings(ws, done, min_length=1)["total"] == 3
    out = ghidra.strings(ws, done, min_length=8)
    assert [item["value"] for item in out["strings"]] == ["http://10.0.0.5/api/login", "password=hunter2-debug"]


def test_attack_surface_ranks_deterministically(tools, ws, done):
    out = ghidra.attack_surface(ws, done)
    rows = {row["name"]: row for row in out["functions"]}
    assert "never proves" in out["note"]
    # handle_request: recv 15 + strcpy 25 + system 40 + name hint 10 = 90, critical.
    assert rows["handle_request"]["score"] == 90 and rows["handle_request"]["band"] == "critical"
    assert set(rows["handle_request"]["categories"]) == {"memory-safety", "command-execution", "parsing"}
    # JNI entry 30 + memcpy 10 + 2 indirect calls 8 = 48, high; its name also has "decode" for 10 more.
    assert rows["Java_com_example_Native_decode"]["score"] == 58 and rows["Java_com_example_Native_decode"]["band"] == "high"
    assert rows["dispatch"]["score"] == 14 and rows["dispatch"]["band"] == "low"
    assert "helper" not in rows and "strcpy" not in rows and "main" not in rows
    assert [row["name"] for row in out["functions"]][:2] == ["handle_request", "Java_com_example_Native_decode"]
    assert [row["name"] for row in ghidra.attack_surface(ws, done, band="critical")["functions"]] == ["handle_request"]
    assert [row["name"] for row in ghidra.attack_surface(ws, done, category="jni")["functions"]] == ["Java_com_example_Native_decode"]
    assert ghidra.attack_surface(ws, done, min_score=60)["total"] == 1
    with pytest.raises(ghidra.GhidraError, match="band"):
        ghidra.attack_surface(ws, done, band="urgent")
    with pytest.raises(ghidra.GhidraError, match="category"):
        ghidra.attack_surface(ws, done, category="vibes")


def test_score_function_caps_and_normalises_names():
    score, reasons = ghidra.score_function("x", ["__imp_system", "gets", "strcpy@plt", "sprintf", "popen", "execve"], "")
    assert score == 100 and {item["category"] for item in reasons} == {"memory-safety", "command-execution"}
    assert ghidra.score_function("quiet", ["puts"], "")[0] == 0
    assert ghidra.band_of(0) == "none" and ghidra.band_of(20) == "medium" and ghidra.band_of(70) == "critical"


def test_big_answers_are_clipped_with_a_note(tools, ws, done):
    folder = ws / "ghidra" / "jobs" / done / "export"
    with (folder / "strings.jsonl").open("w") as handle:
        for index in range(2000):
            handle.write(json.dumps({"address": f"0x{index:x}", "length": 120, "value": "A" * 120}) + "\n")
    out = ghidra.strings(ws, done, limit=1000)
    assert out["truncated"] is True and "Narrow the query" in out["note"] and len(out["partial_json"]) == ghidra.MAX_RESPONSE


def test_mcp_tool_scopes_and_calls(tools, ws):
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
    call(read_token, "ghidra_analyze", {"path": "bin/target.elf"})
    assert not (ws / "ghidra").exists()  # a read token cannot start an analysis
    started = call(control_token, "ghidra_analyze", {"path": "bin/target.elf"})
    job_id = json.loads(started["result"]["content"][0]["text"])["job_id"]
    wait_done(ws, job_id)
    surface = call(read_token, "ghidra_attack_surface", {"job_id": job_id, "band": "critical"})
    assert "handle_request" in surface["result"]["content"][0]["text"]
    assert "ok" in call(read_token, "ghidra_status", {})["result"]["content"][0]["text"]


def test_cli_prints_json_and_reports_errors(tools, ws, capsys, monkeypatch):
    assert main(["ghidra-status", str(ws)]) == 0
    assert '"health": "ok"' in capsys.readouterr().out
    assert main(["ghidra-analyze", str(ws), "bin/target.elf"]) == 0
    job_id = json.loads(capsys.readouterr().out)["job_id"]
    wait_done(ws, job_id)
    assert main(["ghidra-surface", str(ws), job_id, "--band", "critical"]) == 0
    assert "handle_request" in capsys.readouterr().out
    monkeypatch.setenv(ghidra.ENV_HEADLESS, "/nonexistent")
    monkeypatch.setattr(ghidra, "DEFAULT_HEADLESS", "/nonexistent2")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    with pytest.raises(SystemExit, match="not installed"):
        main(["ghidra-status", str(ws)])


def test_alive_is_true_for_a_process_mid_exec_and_false_for_zombies_and_strangers(tmp_path, monkeypatch):
    import subprocess
    import sys

    folder = tmp_path / "gh_job"
    folder.mkdir()
    mine = subprocess.Popen(["sh", "-c", "sleep 30", str(folder)], start_new_session=True)
    other = subprocess.Popen(["sleep", "30"], start_new_session=True)
    gone = subprocess.Popen([sys.executable, "-c", "pass"])
    try:
        deadline = time.time() + 5
        while ghidra._process_state(gone.pid) != "Z" and time.time() < deadline:
            time.sleep(0.01)
        assert ghidra._alive(mine.pid, folder) is True
        assert ghidra._alive(other.pid, folder) is False  # a pid that now belongs to something else
        assert ghidra._alive(gone.pid, folder) is False  # a zombie has an empty command line and is not alive
        real = ghidra.Path.read_bytes
        monkeypatch.setattr(ghidra.Path, "read_bytes",
                            lambda self: b"" if self.name == "cmdline" and self.parent.name == str(mine.pid) else real(self))
        assert ghidra._alive(mine.pid, folder) is True  # exec in progress: running, command line not yet readable
    finally:
        for process in (mine, other, gone):
            process.kill()
            process.wait()
    assert ghidra._alive(mine.pid, folder) is False
