"""stdout.txt and stderr.txt never exceed their caps on the console, however fast the process writes or exits."""
from __future__ import annotations

import errno
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from ssh_fakes import FakeNode, ssh_node

from redteam_ai_toolkit import adapters, executors
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.executors import Binary, LocalExecutor, Output, ProcessSpec, plan_step
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import save_engagement

CAP = 1024 * 1024
BURST = 3 * 1024 * 1024
PYTHON = Binary("python", ("--version",), r"Python 3")
BURSTER = Binary("burst", ("--version",), r"burst 1\.")
# Writes `size` bytes to one stream in a single call and exits at once; a negative size writes until killed.
# `hold <pid file>` starts a child that keeps both pipes open, waits until it recorded its pid, and exits;
# `leave <pid file>` does the same with a child that closed its pipes; `escape <pid file>` with one that also leaves
# its session as a daemon does (setsid), or on Windows asks to break away from the job. The wait keeps a step that is
# stopped at once from killing the child before it could record itself. `orphan <pid file>` starts a child that exits
# at once and exits itself without reaping it, leaving a zombie for whatever adopts it.
BURST_TOOL = r'''
import os, subprocess, sys, time
args = sys.argv[1:]
if args == ["--version"]:
    print("burst 1.0")
    sys.exit(0)

def started(pid_file):
    deadline = time.monotonic() + 20
    while not (os.path.isfile(pid_file) and open(pid_file).read()) and time.monotonic() < deadline:
        time.sleep(0.01)
    print("started")
    sys.exit(0)

def child(pid_file):
    return [sys.executable, "-c", "import os, sys, time; open(sys.argv[1], 'w').write(str(os.getpid())); "
            "time.sleep(60)", pid_file]

if args[0] == "escape":
    quiet = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if sys.platform == "win32":
        try:
            subprocess.Popen(child(args[1]), creationflags=0x01000000 | 0x00000008, **quiet)  # BREAKAWAY | DETACHED
        except OSError:
            subprocess.Popen(child(args[1]), creationflags=0x00000008, **quiet)
    else:
        subprocess.Popen(child(args[1]), start_new_session=True, **quiet)
    started(args[1])
if args[0] in ("hold", "leave"):
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL} if args[0] == "leave" else {}
    subprocess.Popen(child(args[1]), **quiet)
    started(args[1])
if args[0] == "orphan":
    ended = subprocess.Popen([sys.executable, "-c", "pass"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    while open(f"/proc/{ended.pid}/stat").read().rpartition(")")[2].split()[0] != "Z":
        time.sleep(0.01)
    open(args[1], "w").write(str(ended.pid))
    os._exit(0)
stream = sys.stdout.buffer if args[0] == "stdout" else sys.stderr.buffer
size = int(args[1])
if size >= 0:
    stream.write(b"x" * size)
    stream.flush()
    sys.exit(0)
while True:
    stream.write(b"x" * 65536)
    stream.flush()
'''


def use_process(monkeypatch, spec: ProcessSpec) -> None:
    adapter = adapters.adapter("nmap", "run")
    monkeypatch.setitem(adapters.registry(), ("nmap", "run"),
                        replace(adapter, processes=lambda job: (spec,), parse=None, followups=False))


def capped(stream: str) -> tuple[Output, ...]:
    return (Output(stream, cap=CAP, required=False),)


def engagement(workspace: Path, *nodes) -> LiveTools:
    record = Engagement("Stream caps", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    record.agent_controls.allow_tool_execution = True
    record.agent_controls.allow_network_actions = True
    record.rules_of_engagement.allowed_assets = ["127.0.0.1/32", "192.0.2.0/24"]
    record.execution_nodes.extend(nodes)
    save_engagement(workspace, record)
    return LiveTools(workspace)


@pytest.fixture
def local_lab(tmp_path, monkeypatch):
    monkeypatch.setattr(LocalExecutor, "find", lambda self, binary: sys.executable)
    lab = engagement(tmp_path / "engagement")
    script = tmp_path / "burst.py"
    script.write_text(BURST_TOOL, encoding="utf-8")
    return lab, script


@pytest.fixture
def node_lab(tmp_path, monkeypatch):
    fake = FakeNode(tmp_path / "fake", monkeypatch)
    (fake.node_dir / "bin" / "burst.py").write_text(BURST_TOOL, encoding="utf-8")
    workspace = tmp_path / "engagement"
    node = ssh_node(workspace, binaries={"burst": "burst 1.0"})
    return engagement(workspace, node), fake


def run_files(lab: LiveTools, job: dict) -> Path:
    return lab._path(job["id"]).parent


@pytest.mark.parametrize("stream", ["stdout.txt", "stderr.txt"])
def test_local_burst_stays_at_the_cap_and_fails_the_step(local_lab, monkeypatch, stream):
    lab, script = local_lab
    use_process(monkeypatch, ProcessSpec((str(script), stream.removesuffix(".txt"), str(BURST)), binary=PYTHON,
                                         outputs=capped(stream), timeout=30))
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed"
    assert result["error"] == (f"Tool output exceeded its size limit: {stream} reached its cap of {CAP} bytes, "
                               "so the process was stopped.")
    assert (run_files(lab, job) / stream).stat().st_size == CAP


def test_local_writer_that_never_stops_is_terminated(local_lab, monkeypatch):
    lab, script = local_lab
    processes: list[subprocess.Popen] = []
    original = subprocess.Popen

    def popen(*args, **kwargs):
        process = original(*args, **kwargs)
        processes.append(process)
        return process

    monkeypatch.setattr(subprocess, "Popen", popen)
    use_process(monkeypatch, ProcessSpec((str(script), "stdout", "-1"), binary=PYTHON, outputs=capped("stdout.txt"),
                                         timeout=60))
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    started = time.monotonic()
    result = lab.start(job["id"], background=False)
    assert time.monotonic() - started < 20, "the writer ran on toward its 60-second limit"
    assert result["status"] == "failed" and "stdout.txt reached its cap" in result["error"]
    assert processes and processes[-1].poll() is not None
    assert (run_files(lab, job) / "stdout.txt").stat().st_size == CAP


def test_streams_appended_across_steps_share_one_cap(tmp_path):
    spec = ProcessSpec((str(tmp_path / "burst.py"), "stdout", str(200 * 1024)), binary=PYTHON,
                       outputs=capped("stdout.txt"))
    (tmp_path / "burst.py").write_text(BURST_TOOL, encoding="utf-8")
    (tmp_path / "stdout.txt").write_bytes(b"e" * (900 * 1024))  # an earlier step's output
    step = plan_step([sys.executable, *spec.args], spec, "a" * 32)
    handle = LocalExecutor().spawn(step, tmp_path)
    deadline = time.monotonic() + 20
    with pytest.raises(ValueError, match=f"stdout.txt reached its cap of {CAP} bytes"):
        while handle.poll() is None:
            assert time.monotonic() < deadline
            assert handle.sizes()["stdout.txt"] <= CAP
            time.sleep(0.05)
    assert handle.sizes()["stdout.txt"] == CAP == (tmp_path / "stdout.txt").stat().st_size


@pytest.mark.parametrize("stream", ["stdout.txt", "stderr.txt"])
def test_node_burst_stays_at_the_cap_and_fails_the_step(node_lab, monkeypatch, stream):
    lab, fake = node_lab
    use_process(monkeypatch, ProcessSpec((stream.removesuffix(".txt"), str(BURST)), binary=BURSTER,
                                         outputs=capped(stream), timeout=30))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed"
    assert result["error"] == (f"Tool output exceeded its size limit: {stream} reached its cap of {CAP} bytes, "
                               "so the process was stopped.")
    assert (run_files(lab, job) / stream).stat().st_size == CAP


def test_node_writer_that_never_stops_is_terminated_on_the_node(node_lab, monkeypatch):
    lab, fake = node_lab
    use_process(monkeypatch, ProcessSpec(("stdout", "-1"), binary=BURSTER, outputs=capped("stdout.txt"), timeout=60))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    started = time.monotonic()
    result = lab.start(job["id"], background=False)
    assert time.monotonic() - started < 20, "the writer ran on toward its 60-second limit"
    assert result["status"] == "failed" and "stdout.txt reached its cap" in result["error"]
    (stop,) = [call for call in fake.calls() if call.get("op") == "stop"]
    assert stop["client_alive"] is False and stop["tool_alive"] is True  # the remote group was killed by the stop
    assert (run_files(lab, job) / "stdout.txt").stat().st_size == CAP


def alive(pid: int) -> bool:
    if sys.platform == "win32":
        import ctypes
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        code = ctypes.c_ulong()
        ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        ctypes.windll.kernel32.CloseHandle(handle)
        return code.value == 259
    # A zombie has ended; under a PID 1 that never reaps (a CI job container) an orphan stays one.
    try:
        state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()[0]
    except OSError:
        return False
    return state not in ("Z", "X")


def held_by(pid_file: Path) -> int:
    assert pid_file.is_file(), "the child that holds the pipes never started"
    pid = int(pid_file.read_text(encoding="utf-8"))
    deadline = time.monotonic() + 10
    while alive(pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    return pid


HELD = ("stdout.txt and stderr.txt were still open 2 seconds after the tool exited, held by a process it started, "
        "so the process was stopped.")


def test_local_child_holding_the_pipes_is_terminated_and_fails_the_step(local_lab, monkeypatch, tmp_path):
    lab, script = local_lab
    pid_file = tmp_path / "holder.pid"
    use_process(monkeypatch, ProcessSpec((str(script), "hold", str(pid_file)), binary=PYTHON, timeout=30))
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    started = time.monotonic()
    result = lab.start(job["id"], background=False)
    assert time.monotonic() - started < 20, "the step waited on the child toward its 60-second sleep"
    assert result["status"] == "failed" and result["error"] == HELD
    assert not alive(held_by(pid_file)), "the child holding the pipes outlived the step"
    assert (run_files(lab, job) / "stdout.txt").read_bytes().strip() == b"started"


def test_local_child_left_running_with_its_pipes_closed_is_terminated_and_fails_the_step(local_lab, monkeypatch,
                                                                                         tmp_path):
    lab, script = local_lab
    pid_file = tmp_path / "left.pid"
    use_process(monkeypatch, ProcessSpec((str(script), "leave", str(pid_file)), binary=PYTHON, timeout=30))
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed"
    assert result["error"] == ("A process the tool started was still running 2 seconds after the tool exited, "
                               "so the process was stopped.")
    assert not alive(held_by(pid_file)), "the child left running outlived the step"


def test_node_child_holding_the_client_pipes_is_terminated_and_fails_the_step(node_lab, monkeypatch, tmp_path):
    lab, fake = node_lab
    pid_file = tmp_path / "holder.pid"
    use_process(monkeypatch, ProcessSpec(("hold", str(pid_file)), binary=BURSTER, timeout=30))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    started = time.monotonic()
    result = lab.start(job["id"], background=False)
    assert time.monotonic() - started < 20, "the step waited on the child toward its 60-second sleep"
    assert result["status"] == "failed" and result["error"] == HELD
    assert not alive(held_by(pid_file)), "the child holding the pipes outlived the step"
    assert [call["op"] for call in fake.calls()].count("stop") == 1  # the remote group was stopped too
    assert (run_files(lab, job) / "stdout.txt").read_bytes().strip() == b"started"


class FailingPipe:
    """A pipe whose reads fail, standing in for a reader that raises while copying."""

    def __init__(self, pipe) -> None:
        self.pipe = pipe

    def read1(self, size: int) -> bytes:
        raise OSError("injected read failure")

    def close(self) -> None:
        self.pipe.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()


@pytest.mark.parametrize("where", ["console", "node"])
def test_a_reader_that_fails_fails_the_step(request, monkeypatch, where):
    original = subprocess.Popen

    def popen(argv, *args, **kwargs):
        process = original(argv, *args, **kwargs)
        if any("burst" in str(word) for word in argv):  # the tool's own process, not the ssh control calls
            process.stdout = FailingPipe(process.stdout)
        return process

    if where == "console":
        lab, script = request.getfixturevalue("local_lab")
        spec = ProcessSpec((str(script), "stderr", "0"), binary=PYTHON, timeout=30)
        target = {"target": "127.0.0.1", "ports": "443"}
    else:
        lab, _ = request.getfixturevalue("node_lab")
        spec = ProcessSpec(("stderr", "0"), binary=BURSTER, timeout=30)
        target = {"node_id": "EXN-0001", "target": "192.0.2.5", "ports": "443"}
    use_process(monkeypatch, spec)
    job = lab.prepare("nmap", **target)
    monkeypatch.setattr(subprocess, "Popen", popen)
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed"
    assert result["error"] == ("Reading the tool's output failed: stdout.txt: OSError: injected read failure, "
                               "so the process was stopped.")


LEFT = "A process the tool started was still running 2 seconds after the tool exited, so the process was stopped."


def test_local_child_that_leaves_its_session_and_stdio_is_held_by_the_boundary(local_lab, monkeypatch, tmp_path):
    if executors.local_boundary() == executors.SESSION:
        pytest.skip("this host offers only the session boundary, which a setsid child leaves")
    lab, script = local_lab
    pid_file = tmp_path / "escaped.pid"
    use_process(monkeypatch, ProcessSpec((str(script), "escape", str(pid_file)), binary=PYTHON, timeout=30))
    job = lab.prepare("nmap", target="127.0.0.1", ports="443")
    assert job["steps"][0]["boundary"] == executors.local_boundary()
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed" and result["error"] == LEFT
    assert not alive(held_by(pid_file)), "the child that left its session outlived the step"


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows job object")
def test_windows_job_allows_no_breakaway_and_leaves_tools_running_when_closed(tmp_path):
    import ctypes
    from ctypes import wintypes

    class Basic(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]

    class Extended(ctypes.Structure):
        _fields_ = [("Basic", Basic), ("Io", ctypes.c_uint64 * 6), ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t)]

    spec = ProcessSpec(("-c", "import time; time.sleep(20)"), binary=PYTHON)
    handle = LocalExecutor().spawn(plan_step([sys.executable, *spec.args], spec, "a" * 32), tmp_path)
    try:
        info = Extended()
        assert executors._KERNEL32.QueryInformationJobObject(handle._group._job, 9, ctypes.byref(info),
                                                             ctypes.sizeof(info), None)
        breakaway, silent_breakaway, kill_on_close = 0x800, 0x1000, 0x2000
        assert info.Basic.LimitFlags & (breakaway | silent_breakaway | kill_on_close) == 0
    finally:
        handle.kill()


def test_node_child_left_in_the_scope_fails_the_step_and_is_killed(node_lab, monkeypatch):
    lab, fake = node_lab
    lingering = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        fake.configure(linger=(lingering.pid,))
        use_process(monkeypatch, ProcessSpec(("stdout", "0"), binary=BURSTER, timeout=30))
        job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
        result = lab.start(job["id"], background=False)
        assert result["status"] == "failed"
        assert result["error"] == ("A process the tool started was still running on node 192.0.2.10 2 seconds after "
                                   "the tool exited, so the process was stopped.")
        assert lingering.wait(timeout=10) is not None, "the process left in the scope outlived the step"
        ops = [call["op"] for call in fake.calls()]
        assert ops.index("run") < ops.index("settle") < ops.index("stop")
        (settle,) = [call for call in fake.calls() if call["op"] == "settle"]
        assert settle["unit"] == job["steps"][0]["scope"]
    finally:
        if lingering.poll() is None:
            lingering.kill()
            lingering.wait()


def test_node_step_whose_scope_never_started_fails(node_lab, monkeypatch):
    lab, fake = node_lab
    fake.configure(scope_fails=True)
    use_process(monkeypatch, ProcessSpec(("stdout", "0"), binary=BURSTER, timeout=30))
    job = lab.prepare("nmap", node_id="EXN-0001", target="192.0.2.5", ports="443")
    result = lab.start(job["id"], background=False)
    assert result["status"] == "failed"
    assert result["error"] == ("The tool did not start inside its process boundary on node 192.0.2.10; see stderr.txt, "
                               "so the process was stopped.")
    assert "Failed to start transient scope unit" in (run_files(lab, job) / "stderr.txt").read_text(encoding="utf-8")


def test_a_liveness_query_error_stops_the_group_and_fails_the_step(tmp_path, monkeypatch):
    (tmp_path / "burst.py").write_text(BURST_TOOL, encoding="utf-8")
    pid_file = tmp_path / "left.pid"
    spec = ProcessSpec((str(tmp_path / "burst.py"), "leave", str(pid_file)), binary=PYTHON)
    step = plan_step([sys.executable, *spec.args], spec, "a" * 32)

    def broken(self) -> bool:
        raise OSError("injected liveness failure")

    monkeypatch.setattr(executors._Group, "alive", broken)
    handle = LocalExecutor().spawn(step, tmp_path)
    deadline = time.monotonic() + 20
    with pytest.raises(ValueError, match="Supervising the tool failed: OSError: injected liveness failure, so the "
                                         "process was stopped"):
        while handle.poll() is None:
            assert time.monotonic() < deadline
            time.sleep(0.05)
    assert not alive(held_by(pid_file)), "the child outlived a step whose liveness query failed"


def test_a_scope_stop_does_not_depend_on_the_failed_liveness_query(tmp_path, monkeypatch):
    # Where a step runs in a systemd scope (GitHub's runner), kill() must still stop it after alive() raised.
    cgroup = tmp_path / "scope"
    cgroup.mkdir()
    (cgroup / "cgroup.procs").write_text("", encoding="ascii")
    group = object.__new__(executors._Group)
    group.pid, group._job, group._cgroup = 0, 0, cgroup

    def broken(self) -> bool:
        raise OSError("injected liveness failure")

    monkeypatch.setattr(executors._Group, "alive", broken)
    group.kill()
    assert (cgroup / "cgroup.kill").read_text(encoding="ascii") == "1"


def fake_proc(tmp_path, monkeypatch, processes: dict[int, tuple[str, int, int]]) -> None:
    """A /proc of `pid: (state, process group, session)` entries, standing in for a Linux host."""
    for pid, (state, group, session) in processes.items():
        (tmp_path / "proc" / str(pid)).mkdir(parents=True)
        (tmp_path / "proc" / str(pid) / "stat").write_text(f"{pid} (py thon) {state} 1 {group} {session} 0 -1\n",
                                                           encoding="utf-8")
    (tmp_path / "proc" / "self").mkdir()
    monkeypatch.setattr(executors, "_PROC", tmp_path / "proc")


def test_session_group_counts_live_members_of_the_session_and_kills_each(tmp_path, monkeypatch):
    monkeypatch.setattr(executors.sys, "platform", "linux")
    fake_proc(tmp_path, monkeypatch, {4242: ("Z", 4242, 4242),  # the tool, exited and not yet reaped
                                      4243: ("S", 4243, 4242),  # a child that left the process group, not the session
                                      4244: ("Z", 4242, 4242),  # an orphan that ended under a PID 1 that never reaps
                                      4245: ("S", 4245, 4245)})  # another session
    group = executors._Group(SimpleNamespace(pid=4242))
    assert group.alive()
    killed: list[tuple[int, int]] = []

    def kill(pid: int, sig: int) -> None:
        killed.append((pid, sig))
        (tmp_path / "proc" / str(pid) / "stat").write_text(f"{pid} (py) Z 1 {pid} 4242 0 -1\n", encoding="utf-8")

    monkeypatch.setattr(executors.os, "kill", kill)
    monkeypatch.setattr(executors, "signal", SimpleNamespace(SIGKILL=9))
    group.kill()
    assert killed == [(4243, 9)] and not group.alive()


# Runs one step with the orphan tool in a process that adopts orphans and never reaps them, as a CI job container's
# PID 1 does, and prints the step's exit code and the orphan's state.
UNREAPED = r'''
import ctypes, sys, time
from pathlib import Path
from redteam_ai_toolkit import executors
from redteam_ai_toolkit.executors import Binary, LocalExecutor, ProcessSpec, plan_step
assert ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER
executors.local_boundary = lambda: executors.SESSION
run_dir, script = Path(sys.argv[1]), sys.argv[2]
spec = ProcessSpec((script, "orphan", str(run_dir / "orphan.pid")), binary=Binary("python", (), ""))
handle = LocalExecutor().spawn(plan_step([sys.executable, *spec.args], spec, "a" * 32), run_dir)
deadline = time.monotonic() + 20
while (code := handle.poll()) is None and time.monotonic() < deadline:
    time.sleep(0.05)
pid = (run_dir / "orphan.pid").read_text()
print(code, open(f"/proc/{pid}/stat").read().rpartition(")")[2].split()[0])
'''


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc and PR_SET_CHILD_SUBREAPER")
def test_a_child_that_ended_but_was_never_reaped_does_not_hold_the_step(tmp_path):
    (tmp_path / "burst.py").write_text(BURST_TOOL, encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(Path(executors.__file__).resolve().parents[1])}
    result = subprocess.run([sys.executable, "-c", UNREAPED, str(tmp_path), str(tmp_path / "burst.py")],
                            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, env=env)
    assert result.stdout.split() == ["0", "Z"], result.stderr


class BrokenHandle:
    boundary = "test"

    def __init__(self) -> None:
        self.polls = 0
        self.killed = False

    def poll(self) -> int | None:
        self.polls += 1
        raise RuntimeError("liveness query failed")

    def kill(self) -> None:
        self.killed = True

    def sizes(self) -> dict[str, int]:
        return {}


class OneHandle:
    host = "console"

    def __init__(self, handle: BrokenHandle) -> None:
        self.handle = handle

    def spawn(self, step, run_dir):
        return self.handle

    def fetch(self, step, run_dir) -> None:
        raise AssertionError("a failed step's outputs are never fetched")


def test_run_step_stops_the_step_without_polling_it_again(local_lab, tmp_path):
    lab, _ = local_lab
    handle = BrokenHandle()
    step = {"argv": ["x"], "outputs": [], "timeout": 30, "ok_exit_codes": [0]}
    with pytest.raises(RuntimeError, match="liveness query failed"):
        lab._run_step({"id": "a" * 32, "tool": "nmap"}, OneHandle(handle), step, tmp_path)
    assert handle.killed and handle.polls == 1


SCOPE = f"rt-{'a' * 32}-0123abcd.scope"
APP_SLICE = "user.slice/user-1001.slice/user@1001.service/app.slice"


def fake_scope(tmp_path, monkeypatch, cgroup: str, state: str = "S") -> Path:
    """A /proc entry for pid 4242 and a cgroup tree, standing in for a host with a systemd user manager."""
    proc = tmp_path / "proc" / "4242"
    proc.mkdir(parents=True)
    (proc / "cgroup").write_text(f"0::{cgroup}\n", encoding="utf-8")
    (proc / "stat").write_text(f"4242 (systemd-run) {state} 1 4242 4242 0 -1\n", encoding="utf-8")
    monkeypatch.setattr(executors, "_PROC", tmp_path / "proc")
    monkeypatch.setattr(executors, "_CGROUPS", tmp_path / "cgroup")
    directory = tmp_path / "cgroup" / APP_SLICE / SCOPE
    directory.mkdir(parents=True)
    return directory


def test_scope_group_is_alive_while_its_cgroup_holds_a_process_and_kills_through_cgroup_kill(tmp_path, monkeypatch):
    directory = fake_scope(tmp_path, monkeypatch, f"/{APP_SLICE}/{SCOPE}")
    (directory / "cgroup.procs").write_text("4242\n4243\n", encoding="ascii")
    group = executors._Group(SimpleNamespace(pid=4242), SCOPE)
    assert group.alive()
    (directory / "cgroup.procs").write_text("", encoding="ascii")
    assert not group.alive()
    group.kill()
    assert (directory / "cgroup.kill").read_text(encoding="ascii") == "1"
    shutil.rmtree(directory)  # systemd removes an empty scope
    assert not group.alive()
    group.kill()


def test_scope_group_counts_a_fast_tool_whose_scope_is_already_gone(tmp_path, monkeypatch):
    # Measured on the node: an unreaped process's cgroup line ends in "(deleted)" once systemd removed the scope.
    directory = fake_scope(tmp_path, monkeypatch, f"/{APP_SLICE}/{SCOPE} (deleted)", state="Z")
    shutil.rmtree(directory)
    assert not executors._Group(SimpleNamespace(pid=4242), SCOPE).alive()


def test_scope_group_refuses_a_tool_that_never_joined_its_scope(tmp_path, monkeypatch):
    fake_scope(tmp_path, monkeypatch, "/user.slice/user-1001.slice/session-4.scope", state="Z")
    with pytest.raises(OSError, match="did not start inside its systemd scope"):
        executors._Group(SimpleNamespace(pid=4242), SCOPE)


def test_scope_group_liveness_read_error_is_raised_not_read_as_empty(tmp_path, monkeypatch):
    directory = fake_scope(tmp_path, monkeypatch, f"/{APP_SLICE}/{SCOPE}")
    (directory / "cgroup.procs").mkdir()  # unreadable as a file
    group = executors._Group(SimpleNamespace(pid=4242), SCOPE)
    with pytest.raises(OSError):
        group.alive()


def test_local_boundary_is_a_scope_only_where_a_user_manager_answers(tmp_path, monkeypatch):
    monkeypatch.setattr(executors.sys, "platform", "linux")
    monkeypatch.setattr(executors.shutil, "which", lambda name: f"/usr/bin/{name}")
    runtime = tmp_path / "run"
    runtime.mkdir()
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    assert executors.local_boundary() == executors.SESSION  # as on WSL: a runtime directory and systemd-run, no manager
    (runtime / "systemd").mkdir()
    (runtime / "bus").write_text("", encoding="utf-8")
    assert executors.local_boundary() == executors.SYSTEMD_SCOPE
    monkeypatch.delenv("XDG_RUNTIME_DIR")
    assert executors.local_boundary() == executors.SESSION
    monkeypatch.setattr(executors.sys, "platform", "win32")
    assert executors.local_boundary() == executors.JOB_OBJECT


def test_local_scope_plan_names_the_scope_and_wraps_the_tool(tmp_path, monkeypatch):
    monkeypatch.setattr(executors, "local_boundary", lambda: executors.SYSTEMD_SCOPE)
    monkeypatch.setattr(LocalExecutor, "find", lambda self, binary: "/usr/bin/python3")
    step = LocalExecutor().plan(ProcessSpec(("x",), binary=PYTHON), tmp_path, "b" * 32)
    assert step["boundary"] == executors.SYSTEMD_SCOPE
    assert re.fullmatch(rf"rt-{'b' * 32}-[0-9a-f]{{8}}\.scope", step["scope"])
    monkeypatch.setattr(executors.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert executors.scope_command(step["scope"], step["argv"], {"PATH": "/usr/bin"}) == [
        "/usr/bin/systemd-run", "--user", "--scope", "--collect", "--quiet", f"--unit={step['scope']}", "--",
        "/usr/bin/env", "-i", "PATH=/usr/bin", "/usr/bin/python3", "x"]
    with pytest.raises(ValueError, match="containing '='"):
        executors.scope_command(step["scope"], ["/opt/a=b"], {})


def test_a_step_planned_for_another_boundary_is_refused(tmp_path):
    spec = ProcessSpec(("-c", "pass"), binary=PYTHON)
    other = executors.SESSION if executors.local_boundary() != executors.SESSION else executors.SYSTEMD_SCOPE
    step = plan_step([sys.executable, *spec.args], spec, "a" * 32) | {"boundary": other}
    with pytest.raises(ValueError, match="prepare the run again"):
        LocalExecutor().spawn(step, tmp_path)


class _Cgroup:
    """A cgroup directory whose files answer with one error, as a scope does while systemd removes it."""

    def __init__(self, error):
        self.error, self.name = error, "rt-test.scope"

    def __truediv__(self, _name):
        return self

    def read_text(self, **_):
        raise self.error

    def write_text(self, *_, **__):
        raise self.error


def _group_on(error):
    from redteam_ai_toolkit.executors import _Group

    group = object.__new__(_Group)
    group.pid, group._job, group._cgroup = 0, 0, _Cgroup(error)
    return group


@pytest.mark.parametrize("code", [errno.ENOENT, errno.ENODEV])
def test_a_scope_that_is_being_removed_holds_nothing(code):
    group = _group_on(OSError(code, os.strerror(code)))
    assert group.alive() is False
    group.kill()  # nothing to kill and nothing raised


def test_a_read_only_cgroup_is_still_an_error():
    group = _group_on(OSError(errno.EROFS, os.strerror(errno.EROFS)))
    with pytest.raises(OSError):
        group.alive()
    with pytest.raises(OSError):
        group.kill()
