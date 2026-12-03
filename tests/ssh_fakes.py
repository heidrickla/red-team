"""A fake OpenSSH client pair and node for tests: no network, the node is a local directory.

The fake ssh records its argv, then acts out the remote script it was given (run, settle, mkdir, stop,
list outputs, cleanup, health probe) against `node/` under the fake's directory, with /opt/redteam mapped there.
A systemd scope is stood in for by scopes.json: the pids the run put in each scope. The kernel's part, that a
child cannot leave its cgroup, is not faked; the live node check and the local scope test cover it.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

from redteam_ai_toolkit import executors
from redteam_ai_toolkit.execution_nodes import ExecutionNode, NodeStatus, RunnerType, pin_host_key

ROOT = "/opt/redteam"
NODE_DIR = Path(__file__).resolve().parents[1] / "packaging" / "node"
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

COMMON = r'''
import json, os, shlex, shutil, subprocess, sys, time
from pathlib import Path
HERE = Path(__file__).parent
CONFIG = json.loads((HERE / "config.json").read_text(encoding="utf-8"))

def record(entry):
    with (HERE / "calls.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")

def local(path):
    assert path.startswith(CONFIG["root"] + "/"), path
    return Path(CONFIG["local"]) / path[len(CONFIG["root"]) + 1:]

def scopes():
    path = HERE / "scopes.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}

def add_to_scope(unit, pid):
    data = scopes()
    data.setdefault(unit, []).append(pid)
    (HERE / "scopes.json").write_text(json.dumps(data), encoding="utf-8")

def end_scopes(run_id):
    """Kill every process in the run's scopes; return how many were still alive."""
    left = 0
    for unit, pids in scopes().items():
        if unit.startswith(f"rt-{run_id}-"):
            for pid in pids:
                if alive(pid):
                    left += 1
                    kill(pid)
    return left

def kill(pid):
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], capture_output=True, check=False)
    else:
        os.kill(pid, 9)

def alive(pid):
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
'''

FAKE_SSH = COMMON + r'''
argv = sys.argv[1:]
if CONFIG.get("unreachable"):
    record({"prog": "ssh", "argv": argv, "op": "unreachable"})
    print("ssh: connect to host 192.0.2.10 port 2222: Connection timed out", file=sys.stderr)
    sys.exit(255)
split = argv.index("--")
command = argv[split + 2:]
words = shlex.split(command[0]) if len(command) == 1 else []
if words[:2] != ["sh", "-c"] or len(words) != 3:
    record({"prog": "ssh", "argv": argv, "op": "rejected"})
    sys.exit(255)
script = words[2]

if "exec systemd-run" in script:
    parts = script.split(" && ", 3)
    run_dir = local(shlex.split(parts[0])[1])
    if "mkdir -p .tmp" in parts:
        (run_dir / ".tmp").mkdir(exist_ok=True)
    ulimit = next(part for part in parts if part.startswith("ulimit "))
    rest = parts[-1]
    stdin = "devnull" if rest.endswith(" </dev/null") else "ssh"
    launcher, _, tail = rest.removesuffix(" </dev/null").partition(' "HOME=$HOME" ')
    launcher, tail = shlex.split(launcher), shlex.split(tail)
    unit = next(word for word in launcher if word.startswith("--unit=")).removeprefix("--unit=")
    index = tail.index("timeout")
    env, timeout, tool = tail[:index], int(tail[index + 3]), tail[index + 4:]
    record({"prog": "ssh", "argv": argv, "op": "run", "env": env, "ulimit": ulimit, "tool": tool, "timeout": timeout,
            "stdin": stdin, "script": script, "launcher": launcher, "unit": unit})
    if CONFIG.get("scope_fails"):
        print(f"Failed to start transient scope unit: Unit {unit} was already loaded or has a fragment file.",
              file=sys.stderr)
        sys.exit(1)
    (run_dir / ".scope").write_text(unit, encoding="utf-8")
    (run_dir / ".client_pid").write_text(str(os.getpid()), encoding="utf-8")
    if (run_dir / ".stopped").exists():
        sys.exit(1)
    program = HERE / "node" / "bin" / (Path(tool[0]).name + ".py")
    child = subprocess.Popen([sys.executable, str(program), *tool[1:]], cwd=run_dir)
    add_to_scope(unit, child.pid)
    # A process the test started stands in for a child that left the tool's session and stdio but not its scope.
    for pid in CONFIG.get("linger", []):
        add_to_scope(unit, pid)
    try:
        sys.exit(child.wait(timeout=timeout))
    except subprocess.TimeoutExpired:
        child.kill()
        sys.exit(124)
elif "systemctl --user show -p ControlGroup" in script:
    node_dir = shlex.split(script.split(" || ")[0])[1]
    unit = shlex.split(script.split(' = ', 1)[1].split(" ]", 1)[0])[0]
    run_dir = local(node_dir)
    marker = run_dir / ".scope"
    record({"prog": "ssh", "argv": argv, "op": "settle", "dir": node_dir, "unit": unit, "script": script})
    if not marker.is_file() or marker.read_text(encoding="utf-8") != unit:
        print("unstarted")
        sys.exit(0)
    for _ in range(21):
        left = [pid for pid in scopes().get(unit, []) if alive(pid)]
        if not left:
            print("ended")
            sys.exit(0)
        time.sleep(0.1)
    print(f"left {len(left)}")
elif "rm -rf -- " in script:
    node_dir = shlex.split(script.rsplit("; ", 1)[-1])[-1]
    run_dir = local(node_dir)
    # What the run left is recorded before removal, so tests can still read what the tool saw.
    files = sorted(path.relative_to(run_dir).as_posix() for path in run_dir.rglob("*")) if run_dir.is_dir() else []
    tool_json = run_dir / "tool.json"
    entry = {"prog": "ssh", "argv": argv, "op": "cleanup", "dir": node_dir, "files": files, "script": script,
             "tool": json.loads(tool_json.read_text(encoding="utf-8")) if tool_json.is_file() else None}
    # The scope stop comes first in the script, so a lingering process is ended before the directory goes.
    if 0 <= script.find("systemctl --user kill") < script.index("rm -rf -- "):
        entry["scope_left"] = end_scopes(Path(node_dir).name)
    record(entry)
    if CONFIG.get("cleanup_fails"):
        print("rm: cannot remove: Permission denied", file=sys.stderr)
        sys.exit(1)
    shutil.rmtree(run_dir, ignore_errors=True)
elif script.startswith("mkdir -p"):
    record({"prog": "ssh", "argv": argv, "op": "mkdir", "dir": shlex.split(script)[-1]})
    local(shlex.split(script)[-1]).mkdir(parents=True, exist_ok=True)
elif "systemctl --user kill" in script:
    node_dir = shlex.split(script.split(" 2>/dev/null;")[0])[-1].removesuffix("/.stopped")
    run_dir = local(node_dir)
    if run_dir.is_dir():
        (run_dir / ".stopped").touch()
    client = int((run_dir / ".client_pid").read_text()) if (run_dir / ".client_pid").is_file() else 0
    entry = {"prog": "ssh", "argv": argv, "op": "stop", "dir": node_dir, "script": script,
             "client_alive": bool(client) and alive(client)}
    entry["scope_left"] = end_scopes(Path(node_dir).name)
    entry["tool_alive"] = entry["scope_left"] > 0
    record(entry)
elif " || exit 3" in script:
    node_dir = shlex.split(script[script.index("cd "):].split(" || ")[0])[1]
    names = shlex.split(script.split("for n in ", 1)[1].split("; do", 1)[0]) if "for n in " in script else []
    record({"prog": "ssh", "argv": argv, "op": "list", "dir": node_dir, "names": names, "script": script})
    for name in names:
        path = local(node_dir) / name
        if path.is_file() and not path.is_symlink():
            print(f"{name}\t{path.stat().st_size}")
elif "@@" in script:
    record({"prog": "ssh", "argv": argv, "op": "probe", "script": script})
    for line in script.splitlines():
        if line.startswith("printf "):
            marker = shlex.split(line)[2]
            print("\n" + marker)
            print(CONFIG.get("probe", {}).get(marker.split(" ", 1)[1] if " " in marker else "", ""))
else:
    record({"prog": "ssh", "argv": argv, "op": "unknown", "script": script})
    sys.exit(2)
'''

FAKE_SCP = COMMON + r'''
argv = sys.argv[1:]
split = argv.index("--")
sources, target = argv[split + 1:-1], argv[-1]
record({"prog": "scp", "argv": argv, "cwd": os.getcwd()})
def remote_path(value):
    return value.split(":", 1)[1] if "@" in value and ":" in value else None
if remote_path(target) is not None:
    destination = local(remote_path(target).rstrip("/"))
    for source in sources:
        shutil.copyfile(source, destination / Path(source).name)
else:
    (source,) = sources
    path = local(remote_path(source))
    if not path.is_file():
        print(f"scp: {source}: No such file or directory", file=sys.stderr)
        sys.exit(1)
    shutil.copyfile(path, target)
'''

# Stands in for a scanner on the node: answers --version, records argv and cwd, writes what it is told.
FAKE_TOOL = r'''
import json, os, sys, time
from pathlib import Path
args = sys.argv[1:]
if args == ["--version"]:
    print("fakescan 1.0")
    sys.exit(0)
def option(name, default=None):
    return args[args.index(name) + 1] if name in args else default
Path("tool.json").write_text(json.dumps({"argv": args, "cwd": os.getcwd(),
    "read": Path(option("--read")).read_text(encoding="utf-8") if option("--read") else None}), encoding="utf-8")
print("scanning")
time.sleep(float(option("--sleep", "0")))
if option("--out"):
    Path(option("--out")).parent.mkdir(parents=True, exist_ok=True)
    Path(option("--out")).write_bytes(b"x" * int(option("--size", "10")))
sys.exit(int(option("--exit", "0")))
'''


class FakeNode:
    def __init__(self, directory: Path, monkeypatch) -> None:
        self.directory = directory
        self.node_dir = directory / "node"
        (self.node_dir / "bin").mkdir(parents=True)
        (self.node_dir / "runs").mkdir()
        (directory / "fake_ssh.py").write_text(FAKE_SSH, encoding="utf-8")
        (directory / "fake_scp.py").write_text(FAKE_SCP, encoding="utf-8")
        (self.node_dir / "bin" / "fakescan.py").write_text(FAKE_TOOL, encoding="utf-8")
        self.configure()
        # The fakes are Python scripts; a .cmd shim would re-parse the remote command through cmd.exe.
        monkeypatch.setattr(executors, "client", lambda name: [sys.executable, str(directory / f"fake_{name}.py")])

    def configure(self, probe: dict[str, str] | None = None, *, unreachable: bool = False,
                  cleanup_fails: bool = False, scope_fails: bool = False, linger: tuple[int, ...] = ()) -> None:
        config = {"root": ROOT, "local": str(self.node_dir), "probe": probe or {}, "unreachable": unreachable,
                  "cleanup_fails": cleanup_fails, "scope_fails": scope_fails, "linger": list(linger)}
        (self.directory / "config.json").write_text(json.dumps(config), encoding="utf-8")

    def calls(self) -> list[dict]:
        path = self.directory / "calls.jsonl"
        if not path.is_file():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def ssh_node(workspace: Path, **changes) -> ExecutionNode:
    key = workspace / "keys" / "id_ed25519"
    key.parent.mkdir(parents=True, exist_ok=True)
    key.write_text("not a real key\n", encoding="utf-8")
    node = ExecutionNode(id="EXN-0001", name="lab-node-01", runner_type=RunnerType.SSH, address="192.0.2.10",
                         username="redteam", port=2222, identity_file=str(key), working_directory=ROOT,
                         status=NodeStatus.READY, binaries={"fakescan": "fakescan 1.0", "docker": "Docker version 27.5.1"},
                         run_user="1000:1000")
    for name, value in changes.items():
        setattr(node, name, value)
    pin_host_key(workspace, node, HOST_KEY)
    return node


# --- Manifest fixture ---------------------------------------------------------------------------

IMAGE = "ghcr.io/zaproxy/zaproxy:2.17.0"
DIGEST = "sha256:" + "9" * 64
SHA = "a" * 64


def load_node_tools() -> ModuleType:
    """packaging/node/node_tools.py, the provisioner's reader and installer, which is not part of the package."""
    if "node_tools" not in sys.modules:
        loader = importlib.util.spec_from_file_location("node_tools", NODE_DIR / "node_tools.py")
        module = importlib.util.module_from_spec(loader)
        sys.modules["node_tools"] = module
        loader.loader.exec_module(module)
    return sys.modules["node_tools"]


def manifest_fixture(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """An expected manifest written by the provisioner's own writer, and the probe answers of a matching node."""
    node_tools = load_node_tools()
    docker_sha = "d" * 64
    tools = [
        {"name": "docker", "binary": "docker", "version": "27.5.1", "install": "apt", "path": "/usr/bin/docker",
         "link": f"{ROOT}/bin/docker", "sha256": docker_sha, "link_sha256": docker_sha, "source_sha256": "",
         "signature": r"Docker version 27\.5\.1", "version_args": ["--version"], "image": "", "digest": ""},
        {"name": "fakescan", "binary": "fakescan", "version": "1.0", "install": "github-release",
         "path": f"{ROOT}/tools/fakescan/1.0/fakescan", "link": f"{ROOT}/bin/fakescan", "sha256": SHA, "link_sha256": SHA,
         "source_sha256": "b" * 64, "signature": r"fakescan 1\.0", "version_args": ["--version"], "image": "", "digest": ""},
        {"name": "owasp-zap", "binary": "", "version": "2.17.0", "install": "docker", "path": "", "link": "",
         "sha256": "", "link_sha256": "", "source_sha256": "", "signature": "", "version_args": [], "image": IMAGE,
         "digest": DIGEST},
    ]
    data = [{"name": "nuclei-templates", "version": "v10.5.1", "path": f"{ROOT}/data/nuclei-templates",
             "url": "https://example.invalid/t.tar.gz", "sha256": "c" * 64}]
    text = node_tools.dump_manifest(ROOT, tools, data)
    path = tmp_path / "node_manifest.toml"
    path.write_text(text, encoding="utf-8")
    probe = {
        "id": "redteam\n1000\n1000", "host": "lab-node-01", "runs": "ok", "manifest": text, "scope": "ok",
        "sha docker": f"{docker_sha}  /usr/bin/docker\n{docker_sha}  {ROOT}/bin/docker",
        "ver docker": "Docker version 27.5.1, build 27.5.1-0ubuntu3",
        "sha fakescan": f"{SHA}  {ROOT}/tools/fakescan/1.0/fakescan\n{SHA}  {ROOT}/bin/fakescan",
        "ver fakescan": "fakescan 1.0",
        "img owasp-zap": f'["ghcr.io/zaproxy/zaproxy@{DIGEST}"]',
        "data nuclei-templates": "present",
    }
    return path, probe
