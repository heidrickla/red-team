import json
import re
import shlex
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest
from ssh_fakes import DIGEST, HOST_KEY, IMAGE, ROOT, SHA, FakeNode, manifest_fixture, ssh_node

from redteam_ai_toolkit import adapters, executors
from redteam_ai_toolkit.adapters.base import Field, FieldKind
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.execution_nodes import NodeHealthChecker, NodeStatus
from redteam_ai_toolkit.executors import Binary, Output, ProcessSpec, SshExecutor, SshTarget
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import stop_engagement_actions

FAKESCAN = Binary("fakescan", ("--version",), r"fakescan 1\.")
SCOPE = f"rt-{'a' * 32}-0123abcd.scope"
PACKAGE = Path(__file__).resolve().parents[1] / "src" / "redteam_ai_toolkit"


@pytest.fixture
def node_lab(tmp_path, monkeypatch):
    fake = FakeNode(tmp_path / "fake", monkeypatch)
    engagement = Engagement("Node test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["192.0.2.0/24"]
    workspace = tmp_path / "engagement"
    engagement.execution_nodes.append(ssh_node(workspace))
    save_engagement(workspace, engagement)
    return LiveTools(workspace), fake


def use_process(monkeypatch, *specs: ProcessSpec, fields: tuple[Field, ...] = ()) -> None:
    """The nmap run adapter with test processes and no parser; validation, scope and lifecycle stay real."""
    adapter = adapters.adapter("nmap", "run")
    monkeypatch.setitem(adapters.registry(), ("nmap", "run"),
                        replace(adapter, fields=adapter.fields + fields, processes=lambda job: specs, parse=None,
                                followups=False))


def spec(*args: str, outputs=(Output("scan.xml"),), **changes) -> ProcessSpec:
    return ProcessSpec(args, binary=FAKESCAN, outputs=outputs, **changes)


def run_dir(lab, job) -> Path:
    return lab._path(job["id"]).parent


def test_ssh_argv_is_pinned_and_batch(node_lab, monkeypatch):
    lab, fake = node_lab
    node = load_engagement(lab.workspace).execution_nodes[0]
    target = SshTarget.from_node(node)
    argv = target.ssh_argv("true")
    assert argv[2:] == [
        "-F", "none", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", f'UserKnownHostsFile="{node.known_hosts_file}"', "-o", "GlobalKnownHostsFile=none",
        "-o", "IdentitiesOnly=yes", "-o", "UpdateHostKeys=no", "-o", "ClearAllForwardings=yes",
        "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
        "-o", "LogLevel=ERROR", "-i", node.identity_file, "-T", "-p", "2222", "--", "redteam@192.0.2.10",
        "sh -c true",
    ]
    assert target.scp_argv(["./a"], "b")[2:][-6:] == ["-q", "-P", "2222", "--", "./a", "b"]
    # The pinned file is under the engagement and holds exactly the node's key for its address and port.
    known = Path(node.known_hosts_file)
    assert known.is_relative_to(lab.workspace / "execution-nodes" / node.id)
    assert known.read_text(encoding="utf-8") == f"[192.0.2.10]:2222 {HOST_KEY}\n"

    use_process(monkeypatch, spec("--out", "scan.xml"))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    assert lab.start(job["id"], background=False)["status"] == "completed"
    calls = fake.calls()
    assert [call["prog"] for call in calls] == ["ssh", "ssh", "ssh", "ssh", "scp", "ssh"]  # mkdir, run, settle, list, fetch, cleanup
    assert all(call["argv"][:-1] == argv[2:-1] for call in calls if call["prog"] == "ssh")
    scp = target.scp_argv(["x"], "y")[2:-2]
    assert all(call["argv"][:-2] == scp for call in calls if call["prog"] == "scp")

    assert SshTarget.from_node(replace(node, address=" 198.51.100.5 ")).address == "198.51.100.5"
    for address in ("node.example.test", "-oProxyCommand=x", "198.51.100.5/32"):
        with pytest.raises(ValueError, match="IP literal"):
            SshTarget.from_node(replace(node, address=address))
    for bad in ("C:/keys/%h", 'C:/a"b'):
        with pytest.raises(ValueError, match="without %"):
            SshTarget.from_node(replace(node, identity_file=bad))
    with pytest.raises(ValueError, match="Pin the node's host key"):
        SshTarget.from_node(replace(node, known_hosts_file=str(lab.workspace / "absent")))


def test_windows_client_is_the_system_openssh(monkeypatch, tmp_path):
    monkeypatch.setattr(executors.sys, "platform", "win32")
    monkeypatch.setenv("SYSTEMROOT", str(tmp_path))
    with pytest.raises(ValueError, match="OpenSSH Client"):
        executors.client("ssh")
    (tmp_path / "System32" / "OpenSSH").mkdir(parents=True)
    (tmp_path / "System32" / "OpenSSH" / "ssh.exe").write_bytes(b"")
    assert executors.client("ssh") == [str(tmp_path / "System32" / "OpenSSH" / "ssh.exe")]


def test_remote_command_is_shlex_joined_single_argument(node_lab, monkeypatch):
    lab, fake = node_lab
    hostile = ["a b", "'; rm -rf / #", "$(id)", "`id`", "&& echo pwned", 'x"y', "\\", "*"]
    use_process(monkeypatch, spec("--out", "scan.xml", *hostile, env=(("AWS_PROFILE", "lab o'brien"),)))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    (call,) = [call for call in fake.calls() if call.get("op") == "run"]
    remote = call["argv"][-1]
    assert call["argv"][-2] == "redteam@192.0.2.10" and call["argv"][-3] == "--"
    words = shlex.split(remote)
    assert words[:2] == ["sh", "-c"] and len(words) == 3
    cd, scratch, ulimit, tool = words[2].split(" && ", 3)
    node_dir = f"{ROOT}/runs/{job['id']}"
    assert shlex.split(cd) == ["cd", node_dir] and scratch == "mkdir -p .tmp"
    # 8 MiB default cap in POSIX 512-byte blocks.
    assert ulimit == f"ulimit -f {8 * 1024 * 1024 // 512}"
    scope = job["steps"][0]["scope"]
    assert re.fullmatch(rf"rt-{job['id']}-[0-9a-f]{{8}}\.scope", scope) and job["steps"][0]["boundary"] == "systemd-scope"
    launcher, _, rest = tool.partition(' "HOME=$HOME" ')
    assert shlex.split(launcher) == ["exec", "systemd-run", "--user", "--scope", "--collect", "--quiet", f"--unit={scope}",
                                     "--", "sh", "-c", executors.SCOPE_ENTRY, scope, "env", "-i"]
    assert rest.endswith(" </dev/null")
    assert shlex.split(rest.removesuffix(" </dev/null")) == [
        f"PATH={ROOT}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8",
        f"TMPDIR={node_dir}/.tmp", "AWS_PROFILE=lab o'brien", "timeout", "-k", "5", "60", f"{ROOT}/bin/fakescan",
        "--out", "scan.xml", *hostile]
    # The tool received every hostile word intact, as one argv element each, in the node run directory.
    (cleanup,) = [call for call in fake.calls() if call.get("op") == "cleanup"]
    assert cleanup["tool"]["argv"] == ["--out", "scan.xml", *hostile]
    assert result["result"]["steps"][0]["argv"][0] == f"{ROOT}/bin/fakescan"


def test_stop_kills_local_ssh_then_remote_group(node_lab, monkeypatch):
    lab, fake = node_lab
    use_process(monkeypatch, spec("--out", "scan.xml", "--sleep", "30", timeout=120))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    lab.start(job["id"])
    marker = fake.node_dir / "runs" / job["id"] / ".scope"
    deadline = time.monotonic() + 15
    while not marker.is_file() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert marker.is_file(), "the remote run never started"
    stop_engagement_actions(lab.workspace)
    deadline = time.monotonic() + 20
    while lab.get(job["id"])["status"] not in {"cancelled", "failed"} and time.monotonic() < deadline:
        time.sleep(0.05)
    finished = lab.get(job["id"])
    assert finished["status"] == "cancelled", finished["error"]
    (stop,) = [call for call in fake.calls() if call.get("op") == "stop"]
    assert stop["dir"] == f"{ROOT}/runs/{job['id']}"
    assert stop["client_alive"] is False, "the local ssh client must be dead before the remote group is stopped"
    assert stop["tool_alive"] is True, "the remote process outlived its session and had to be killed"
    pattern = shlex.quote(f"rt-{job['id']}-*.scope")
    assert f"systemctl --user kill --signal=SIGTERM {pattern}" in stop["script"]
    assert f"systemctl --user kill --signal=SIGKILL {pattern}" in stop["script"]
    assert not (fake.node_dir / "runs" / job["id"] / "scan.xml").exists()


def test_fetch_refuses_output_over_cap(node_lab, monkeypatch):
    lab, fake = node_lab
    use_process(monkeypatch, spec("--out", "scan.xml", "--size", "2000", outputs=(Output("scan.xml", cap=1000),)))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed"
    assert "exceeded its size limit: scan.xml" in result["error"]
    assert not (run_dir(lab, job) / "scan.xml").exists()
    # Refused from the listed size: nothing was copied back.
    assert not [call for call in fake.calls() if call["prog"] == "scp"]
    (run,) = [call for call in fake.calls() if call.get("op") == "run"]
    assert run["ulimit"] == f"ulimit -f {8 * 1024 * 1024 // 512}"


def test_fetch_rechecks_cap_after_copy(node_lab, monkeypatch, tmp_path):
    lab, fake = node_lab
    node = load_engagement(lab.workspace).execution_nodes[0]
    executor = SshExecutor(node)
    step = {"node_dir": f"{ROOT}/runs/{'b' * 32}", "outputs": [{"name": "scan.xml", "cap": 1000, "required": True}],
            "container": ""}
    remote = fake.node_dir / "runs" / ("b" * 32)
    remote.mkdir(parents=True)
    (remote / "scan.xml").write_bytes(b"x" * 10)
    real_copy = SshTarget.copy

    def grow(self, sources, target, cwd):
        real_copy(self, sources, target, cwd)
        (cwd / "scan.xml").write_bytes(b"x" * 5000)  # the file changed between listing and copying

    monkeypatch.setattr(SshTarget, "copy", grow)
    local = tmp_path / "local"
    local.mkdir()
    with pytest.raises(ValueError, match="exceeded its size limit: scan.xml"):
        executor.fetch(step, local)
    assert not (local / "scan.xml").exists()


def test_missing_required_output_fails_run(node_lab, monkeypatch):
    lab, fake = node_lab
    use_process(monkeypatch, spec("--size", "1", outputs=(Output("scan.xml"), Output("extra.txt", required=False))))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed"
    assert result["error"] == "nmap did not produce scan.xml."
    (listing,) = [call for call in fake.calls() if call.get("op") == "list"]
    assert listing["names"] == ["extra.txt", "scan.xml"]


def test_subpath_outputs_and_streams_come_back_capped(node_lab, monkeypatch):
    lab, fake = node_lab
    outputs = (Output("scout/results/report.js", cap=4096), Output("stdout.txt", cap=4096))
    use_process(monkeypatch, spec("--out", "scout/results/report.js", "--size", "100", outputs=outputs))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    directory = run_dir(lab, job)
    assert (directory / "scout" / "results" / "report.js").stat().st_size == 100
    assert (directory / "stdout.txt").read_text(encoding="utf-8").strip() == "scanning"
    assert result["files"] == ["result.json", "scout/results/report.js", "stdout.txt"]
    (listing,) = [call for call in fake.calls() if call.get("op") == "list"]
    assert listing["names"] == ["scout/results/report.js"]  # streams arrive over the ssh session itself
    assert 'realpath -e -- "$n"' in listing["script"]  # a symlinked output is never listed, so never fetched
    for bad in ("../x", "/etc/passwd", "a/../b", "./a", "a//b", "a/b/c/d/e"):
        with pytest.raises(ValueError, match="Invalid declared output name"):
            executors.plan_step(["x"], spec(outputs=(Output(bad),)), "c" * 32)


def test_check_hook_stops_run_before_next_step(node_lab, monkeypatch):
    lab, fake = node_lab

    def wrong_account(directory: Path) -> None:
        if "scanning" in (directory / "stdout.txt").read_text(encoding="utf-8"):
            raise PermissionError("Caller identity is not the scoped account.")

    use_process(monkeypatch, spec("--out", "identity.json", outputs=(Output("identity.json"),), check=wrong_account),
                spec("--out", "scan.xml"))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed"
    assert result["error"] == "Caller identity is not the scoped account."
    assert len([call for call in fake.calls() if call.get("op") == "run"]) == 1


def test_health_check_is_one_ssh_call_and_matches_manifest(node_lab, monkeypatch, tmp_path):
    lab, fake = node_lab
    manifest, probe = manifest_fixture(tmp_path)
    engagement = load_engagement(lab.workspace)
    node = engagement.execution_nodes[0]
    node.status, node.binaries, node.run_user = NodeStatus.PLANNED, {}, ""
    fake.configure(probe)
    result = NodeHealthChecker(manifest).check(node)
    assert [call["op"] for call in fake.calls()] == ["probe"]
    assert result.ok, result.warnings
    assert node.status is NodeStatus.READY
    assert node.run_user == "1000:1000"
    assert node.binaries == {"docker": "Docker version 27.5.1, build 27.5.1-0ubuntu3", "fakescan": "fakescan 1.0"}
    assert node.images == [IMAGE, f"{IMAGE}@{DIGEST}"]
    assert node.available_tools["fakescan"] == "fakescan 1.0"
    script = fake.calls()[0]["argv"][-1]
    assert shlex.split(script)[:2] == ["sh", "-c"]

    # Any one difference keeps the node out of READY and withdraws what it may run.
    for key, value in (("sha fakescan", f"{'0' * 64}  {ROOT}/tools/fakescan/1.0/fakescan\n{SHA}  {ROOT}/bin/fakescan"),
                       ("ver fakescan", "fakescan 2.0"),
                       ("img owasp-zap", '["ghcr.io/zaproxy/zaproxy@sha256:' + "1" * 64 + '"]'),
                       ("data nuclei-templates", ""),
                       ("manifest", probe["manifest"].replace('version = "1.0"', 'version = "1.1"'))):
        fake.configure(probe | {key: value})
        result = NodeHealthChecker(manifest).check(node)
        assert not result.ok and node.status is NodeStatus.MISMATCH, key
        assert node.binaries == {} and node.images == [], key

    fake.configure(unreachable=True)
    assert not NodeHealthChecker(manifest).check(node).ok and node.status is NodeStatus.UNREACHABLE


def test_snapshot_inputs_are_staged_into_node_run_dir(node_lab, monkeypatch, tmp_path):
    lab, fake = node_lab
    source = tmp_path / "targets.txt"
    source.write_text("approved input\n", encoding="utf-8")
    field = Field("list", FieldKind.LOCAL_FILE, "Input list", required=False, snapshot="input.txt")
    use_process(monkeypatch, spec("--out", "scan.xml", "--read", "input.txt"), fields=(field,))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443", list=str(source))
    source.write_text("changed after approval\n", encoding="utf-8")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    node_dir = f"{ROOT}/runs/{job['id']}"
    mkdir, upload = fake.calls()[:2]
    assert mkdir["op"] == "mkdir" and mkdir["dir"] == node_dir
    assert upload["prog"] == "scp" and upload["argv"][-2:] == ["./input.txt", f"redteam@192.0.2.10:{node_dir}/"]
    assert Path(upload["cwd"]).resolve() == run_dir(lab, job).resolve()
    (cleanup,) = [call for call in fake.calls() if call.get("op") == "cleanup"]
    recorded = cleanup["tool"]
    assert recorded["read"] == "approved input\n"
    assert Path(recorded["cwd"]).resolve() == (fake.node_dir / "runs" / job["id"]).resolve()


def test_image_steps_run_as_node_user_with_run_dir_mounted(node_lab, monkeypatch):
    lab, _ = node_lab
    engagement = load_engagement(lab.workspace)
    engagement.execution_nodes[0].images = [IMAGE, f"{IMAGE}@{DIGEST}"]
    save_engagement(lab.workspace, engagement)
    use_process(monkeypatch, ProcessSpec(("zap-baseline.py", "-J", "/out/zap.json"), image=f"{IMAGE}@{DIGEST}",
                                         outputs=(Output("zap.json"),)))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    (argv,) = job["argv"]
    assert argv[:2] == [f"{ROOT}/bin/docker", "run"]
    assert argv[argv.index("-v") + 1] == f"{ROOT}/runs/{job['id']}:/out"
    assert argv[argv.index("--user") + 1] == "1000:1000"
    assert job["steps"][0]["container"] == f"rt-{job['id']}"
    # An image with its own uid keeps it and gains the node user's group, mounted where the image expects.
    engagement = load_engagement(lab.workspace)
    engagement.execution_nodes[0].run_user = "1001:1001"
    save_engagement(lab.workspace, engagement)
    use_process(monkeypatch, ProcessSpec(("zap-baseline.py", "-J", "zap.json"), image=f"{IMAGE}@{DIGEST}",
                                         outputs=(Output("zap.json"),), container_dir="/zap/wrk", container_user="1000"))
    (argv,) = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")["argv"]
    assert argv[argv.index("--user") + 1] == "1000:1001"
    assert argv[argv.index("-w") + 1] == "/zap/wrk" and argv[argv.index("-v") + 1].endswith(":/zap/wrk")
    use_process(monkeypatch, ProcessSpec(("x",), image="ghcr.io/other/image:1", outputs=(Output("x.json"),)))
    with pytest.raises(ValueError, match="not verified on node"):
        lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")


def test_node_binary_must_match_signature_at_prepare(node_lab, monkeypatch):
    lab, _ = node_lab
    use_process(monkeypatch, ProcessSpec(("x",), binary=Binary("fakescan", ("--version",), r"fakescan 2\."),
                                         outputs=(Output("scan.xml"),)))
    with pytest.raises(ValueError, match="not the expected version"):
        lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")


def test_recover_interrupted_stops_remote_processes(node_lab, monkeypatch):
    lab, fake = node_lab
    use_process(monkeypatch, spec("--out", "scan.xml"))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    job.update(status="running")
    lab._save(job)
    (fake.node_dir / "runs" / job["id"]).mkdir()
    lab.recover_interrupted()
    assert lab.get(job["id"])["status"] == "interrupted", lab.get(job["id"])["error"]
    assert "could not be stopped" not in lab.get(job["id"])["error"]
    (stop,) = [call for call in fake.calls() if call.get("op") == "stop"]
    assert stop["dir"] == f"{ROOT}/runs/{job['id']}"


def test_node_path_fields_stay_under_node_data_root(node_lab, monkeypatch):
    lab, _ = node_lab
    engagement = load_engagement(lab.workspace)
    engagement.rules_of_engagement.allowed_assets += ["path:/"]
    save_engagement(lab.workspace, engagement)
    field = Field("wordlist", FieldKind.NODE_PATH, "Wordlist", required=False)
    use_process(monkeypatch, spec("--out", "scan.xml"), fields=(field,))
    for bad in ("/etc/shadow", "/opt/redteam/data/../runs/x", "/opt/redteam/database"):
        with pytest.raises(ValueError, match=r"under the node's data directory|without '\.\.'"):
            lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443", wordlist=bad)
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443",
                      wordlist="/opt/redteam/data/seclists/common.txt")
    assert job["options"]["wordlist"] == "/opt/redteam/data/seclists/common.txt"


def test_no_shell_string_execution_path_remains():
    """Every shell word sent to a node goes through shlex; nothing builds `cd ... &&` text from input."""
    offenders = []
    for path in sorted(PACKAGE.rglob("*.py")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"""f["'][^"']*\bcd \{(?!shlex\.quote\()|["']cd ["']\s*\+|shell=True|os\.system\(|os\.popen\(|\.format\([^)]*\).*&&""", line):
                offenders.append(f"{path.name}:{number}: {line.strip()}")
            if re.search(r"\bcd\b.*&&", line) and "shlex.join([\"cd\"" not in line and "shlex.quote" not in line:
                offenders.append(f"{path.name}:{number}: {line.strip()}")
    assert offenders == []
    source = (PACKAGE / "execution_nodes.py").read_text(encoding="utf-8")
    assert "_argv_for_node" not in source and "default_tool_checks" not in source


def test_remote_tool_stdin_is_dev_null(node_lab, monkeypatch):
    # Measured on the node: under Win32-OpenSSH with stdin=DEVNULL the remote stdin is a pipe that never ends.
    lab, fake = node_lab
    use_process(monkeypatch, spec("--out", "scan.xml"))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    assert lab.start(job["id"], background=False)["status"] == "completed"
    (run,) = [call for call in fake.calls() if call.get("op") == "run"]
    assert run["stdin"] == "devnull"
    assert run["script"].split(" && ", 3)[-1].startswith("exec systemd-run ")
    assert executors.run_script(f"{ROOT}/runs/{'a' * 32}", ["x"], 5, 512, {}, ROOT, SCOPE).endswith(" x </dev/null")


def test_scratch_limit_raises_the_file_size_limit_not_output_caps(node_lab, monkeypatch):
    lab, fake = node_lab
    scratch = 2 * 1024 * 1024 * 1024
    use_process(monkeypatch, spec("--out", "scan.xml", "--size", "2000", outputs=(Output("scan.xml", cap=1000),),
                                  scratch_limit=scratch))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    assert job["steps"][0]["file_limit"] == scratch
    result = lab.start(job["id"], background=False)
    (run,) = [call for call in fake.calls() if call.get("op") == "run"]
    assert run["ulimit"] == f"ulimit -f {scratch // 512}"
    # The declared output's own cap still holds at fetch.
    assert result["status"] == "failed" and "exceeded its size limit: scan.xml" in result["error"]
    assert executors.plan_step(["x"], spec(), "c" * 32)["file_limit"] == executors.MAX_OUTPUT
    image = ProcessSpec(("x",), image="img", outputs=(Output("x.json"),), scratch_limit=scratch)
    assert f"fsize={scratch}:{scratch}" in executors.docker_args(image, "/m", "c" * 32)


def test_node_run_directory_is_removed_after_publication(node_lab, monkeypatch):
    lab, fake = node_lab
    source = lab.workspace.parent / "targets.txt"
    source.write_text("approved input\n", encoding="utf-8")
    field = Field("list", FieldKind.LOCAL_FILE, "Input list", required=False, snapshot="input.txt")
    use_process(monkeypatch, spec("--out", "scan.xml", "--read", "input.txt"), fields=(field,))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443", list=str(source))
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result["error"]
    assert "cleanup_error" not in result
    (cleanup,) = [call for call in fake.calls() if call.get("op") == "cleanup"]
    assert cleanup["dir"] == f"{ROOT}/runs/{job['id']}"
    assert {"input.txt", "scan.xml", ".tmp"} <= set(cleanup["files"])
    assert [call.get("op") for call in fake.calls()][-1] == "cleanup"  # after the outputs were fetched
    assert not (fake.node_dir / "runs" / job["id"]).exists()
    assert (run_dir(lab, job) / "scan.xml").is_file()


def test_node_cleanup_failure_is_noted_on_the_run_not_raised(node_lab, monkeypatch):
    lab, fake = node_lab
    fake.configure(cleanup_fails=True)
    use_process(monkeypatch, spec("--out", "scan.xml", "--exit", "3"))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    result = lab.start(job["id"], background=False)
    # A failed run is cleaned up too, and a cleanup failure leaves the run's own outcome as it was.
    assert result["status"] == "failed" and "exited with code 3" in result["error"]
    assert "was not removed" in result["cleanup_error"] and "Permission denied" in result["cleanup_error"]
    assert [call.get("op") for call in fake.calls()][-1] == "cleanup"


def test_tool_temp_files_go_to_the_run_directory():
    node_dir = f"{ROOT}/runs/{'a' * 32}"
    script = executors.run_script(node_dir, ["x"], 5, 512, {}, ROOT, SCOPE)
    parts = script.split(" && ", 3)
    assert parts.index("mkdir -p .tmp") < len(parts) - 1
    words = shlex.split(parts[-1].partition(' "HOME=$HOME" ')[2].removesuffix(" </dev/null"))
    assert words[2] == f"TMPDIR={node_dir}/.tmp"
    assert executors.cleanup_script(node_dir).endswith(f"; rm -rf -- {node_dir}")


def test_ssh_client_gets_programdata_but_tools_do_not(monkeypatch):
    # Measured: Win32-OpenSSH 9.5 exits 255 silently when PROGRAMDATA is missing from its environment.
    monkeypatch.setenv("PROGRAMDATA", r"C:\ProgramData")
    assert executors.client_env()["PROGRAMDATA"] == r"C:\ProgramData"
    assert "PROGRAMDATA" not in executors.safe_env()


def test_cleanup_ends_a_lingering_scope_before_removing_the_directory(node_lab):
    lab, fake = node_lab
    node = load_engagement(lab.workspace).execution_nodes[0]
    run_id = "c" * 32
    (fake.node_dir / "runs" / run_id).mkdir()
    lingering = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        (fake.directory / "scopes.json").write_text(json.dumps({f"rt-{run_id}-0123abcd.scope": [lingering.pid]}),
                                                    encoding="utf-8")
        SshExecutor(node).cleanup(run_id)
        (cleanup,) = [call for call in fake.calls() if call.get("op") == "cleanup"]
        assert cleanup["scope_left"] == 1
        assert lingering.wait(timeout=10) is not None, "the process left in the run's scope outlived its cleanup"
        assert not (fake.node_dir / "runs" / run_id).exists()
    finally:
        if lingering.poll() is None:
            lingering.kill()
            lingering.wait()
