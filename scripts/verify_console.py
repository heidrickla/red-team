"""Build, serve and tear down the throwaway engagement the console guide describes, to check the running console.

    python scripts/verify_console.py build <dir>      the documented engagement in <dir>
    python scripts/verify_console.py serve <dir>      the console on it, and a launch URL that carries no token
    python scripts/verify_console.py teardown <dir>   stop what serve and build started and remove what build made

The tcp-connect runs scan only ports this script controls: one listener it keeps open and two ports it bound and
closed, all on 127.0.0.1. Every other address is a documentation address. Everything lives in <dir>, and
<dir>/verify-console.json records the processes, ports and files so teardown removes exactly those.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

NUCLEI_FIXTURE = ROOT / "tests" / "adapters" / "fixtures" / "nuclei" / "nuclei.jsonl"
STATE = "verify-console.json"
MARKER = "verify_console"
WORKSPACE, KEYS, CONSOLE_LOG = "engagement", "keys", "console.log"
HOST = "127.0.0.1"
SCOPE = ("127.0.0.1", "192.0.2.10", "domain:app.example.test")
NODE = {"name": "node-01", "address": "192.0.2.20", "user": "redteam"}
WINDOWS = os.name == "nt"
# No console window for the background processes, and none of them dies with the shell that started it.
CREATION_FLAGS = 0x08000000 | 0x00000200 if WINDOWS else 0  # CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP


class VerifyError(RuntimeError):
    pass


# State ---------------------------------------------------------------------------------------------------------------

def state_path(base: Path) -> Path:
    return base / STATE


def load_state(base: Path) -> dict[str, Any]:
    path = state_path(base)
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise VerifyError(f"{path} is missing or unreadable, so {base} is not a verify_console directory.") from exc
    if state.get("made_by") != MARKER:
        raise VerifyError(f"{path} was not written by verify_console.")
    return state


def save_state(base: Path, state: dict[str, Any]) -> None:
    state_path(base).write_text(json.dumps(state, indent=2), encoding="utf-8")


def made(base: Path, state: dict[str, Any], name: str) -> Path:
    """Record a path in <dir> before creating it, so a build that fails part way still tears down."""
    if name not in state["made"]:
        state["made"].append(name)
        save_state(base, state)
    return base / name


# Processes -----------------------------------------------------------------------------------------------------------

def _windows_process(pid: int) -> tuple[bool, str] | None:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    kernel32.GetProcessTimes.argtypes = (wintypes.HANDLE, *[ctypes.POINTER(wintypes.FILETIME)] * 4)
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        code = wintypes.DWORD()
        times = [wintypes.FILETIME() for _ in range(4)]
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return None
        if not kernel32.GetProcessTimes(handle, *(ctypes.byref(item) for item in times)):
            return None
        created = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
        return code.value == 259, str(created)  # STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def process_identity(pid: int) -> tuple[bool, str] | None:
    """(alive, start time) of a process, or None when there is no such process.

    The start time tells a recorded process from a later one that reused its PID. A zombie counts as ended;
    os.kill(pid, 0) is not used, since on Windows it ends the process and on Linux a zombie answers it.
    """
    if WINDOWS:
        return _windows_process(pid)
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except OSError:
        return None
    fields = stat[stat.rindex(")") + 2:].split()
    return fields[0] not in {"Z", "X"}, fields[19]


def spawn(base: Path, state: dict[str, Any], role: str, argv: list[str], *, stdin: str = "",
          stdout: Any = subprocess.PIPE, stderr: Any = subprocess.DEVNULL) -> tuple[subprocess.Popen, str]:
    """Start a child of this script, record it in the state at once, and return it with its first line of output."""
    process = subprocess.Popen(
        [sys.executable, "-u", str(Path(__file__).resolve()), *argv], cwd=str(ROOT),
        stdin=subprocess.PIPE, stdout=stdout, stderr=stderr, text=True,
        creationflags=CREATION_FLAGS, start_new_session=not WINDOWS)
    identity = process_identity(process.pid)
    state["processes"][role] = {"pid": process.pid, "started": identity[1] if identity else ""}
    save_state(base, state)
    assert process.stdin is not None
    process.stdin.write(stdin + "\n")
    process.stdin.close()
    first = process.stdout.readline().strip() if stdout is subprocess.PIPE and process.stdout else ""
    if process.stdout:
        process.stdout.close()
    return process, first


def stop_process(entry: dict[str, Any]) -> str:
    pid, started = entry["pid"], entry.get("started", "")
    # killpg on 0, 1 or our own group would signal far more than the recorded child.
    if not isinstance(pid, int) or pid <= 1 or (not WINDOWS and pid == os.getpgid(0)):
        return "left alone: not a child this script started"
    identity = process_identity(pid)
    if identity is None or not identity[0]:
        return "already ended"
    if not started or identity[1] != started:
        return "left alone: the PID now belongs to another process"
    if WINDOWS:
        # /T takes the console's own children (such as an ssh health check) with it.
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, check=False,
                       creationflags=0x08000000)
    else:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pid, signal.SIGTERM)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        identity = process_identity(pid)
        if identity is None or not identity[0] or identity[1] != started:
            return "stopped"
        time.sleep(0.1)
    if not WINDOWS:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pid, signal.SIGKILL)
    return "stop requested; still running after 10 seconds"


def port_answers(port: int) -> bool:
    try:
        with socket.create_connection((HOST, port), timeout=1):
            return True
    except OSError:
        return False


# build ---------------------------------------------------------------------------------------------------------------

def host_key() -> str:
    """A well-formed ed25519 public host key for the documentation node, which nothing ever connects to."""
    def string(data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + data
    return "ssh-ed25519 " + base64.b64encode(string(b"ssh-ed25519") + string(os.urandom(32))).decode("ascii")


def closed_ports(count: int) -> list[int]:
    """Ports this script bound and closed, so no service of this host is among them."""
    sockets = [socket.create_server((HOST, 0)) for _ in range(count)]
    ports = [item.getsockname()[1] for item in sockets]
    for item in sockets:
        item.close()
    return ports


def build(base: Path) -> dict[str, Any]:
    from redteam_ai_toolkit import cli
    from redteam_ai_toolkit.admin import AdminAuthority
    from redteam_ai_toolkit.live_tools import LiveTools
    from redteam_ai_toolkit.models import Engagement
    from redteam_ai_toolkit.storage import load_engagement, save_engagement
    from redteam_ai_toolkit.workflow_actions import run_scope_command

    if state_path(base).exists():
        raise VerifyError(f"{base} already holds a build; run teardown first.")
    if base.exists() and any(base.iterdir()):
        raise VerifyError(f"{base} is not empty; give build a new or empty directory.")
    created = not base.exists()
    base.mkdir(parents=True, exist_ok=True)
    state: dict[str, Any] = {"made_by": MARKER, "created_dir": created, "made": [], "processes": {}, "ports": {}}
    save_state(base, state)

    workspace = made(base, state, WORKSPACE)
    engagement = Engagement("Example lab", "analyst", admin_authority=AdminAuthority(admin_name="analyst"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    save_engagement(workspace, engagement)
    for command in (f"/add-target {SCOPE[0]}", *(f"/allow {entry}" for entry in SCOPE[1:])):
        result = run_scope_command(workspace, command)
        if not result["ok"]:
            raise VerifyError(f"Scope refused {command}: {result['message']}")

    # add-node needs an identity file; the node's documentation address is never reached, so it holds no key.
    keys = made(base, state, KEYS)
    keys.mkdir()
    identity = keys / f"{NODE['name']}-identity"
    identity.write_text("Placeholder: node-01 has a documentation address and is never connected to.\n",
                        encoding="utf-8")
    with contextlib.redirect_stdout(io.StringIO()):
        code = cli.main(["add-node", str(workspace), "--name", NODE["name"], "--address", NODE["address"],
                         "--user", NODE["user"], "--identity-file", str(identity), "--host-key", host_key()])
    if code:
        raise VerifyError("add-node refused the documentation node.")

    _, line = spawn(base, state, "listener", ["_listen"])
    if not line.isdigit():
        raise VerifyError("The listener did not report its port.")
    open_port, shut = int(line), closed_ports(2)
    state["ports"] = {"open": open_port, "closed": shut}
    save_state(base, state)
    ports = ",".join(str(port) for port in [open_port, *shut])

    tools = LiveTools(workspace)
    run = tools.start(tools.prepare("tcp-connect", target=HOST, ports=ports)["id"], background=False)
    states = {item["port"]: item["state"] for item in run.get("result", {}).get("ports", [])}
    # A closed loopback port reads closed on Linux and unknown on Windows, whose refusal outlasts the 2 s timeout.
    if (run["status"] != "completed" or set(states) != {open_port, *shut} or states[open_port] != "open"
            or any(states[port] == "open" for port in shut)):
        raise VerifyError(f"The tcp-connect run saw {states}; only port {open_port} should be open, so another "
                          "process may hold a port.")
    pending = tools.prepare("tcp-connect", target=HOST, ports=ports)

    before = {item.id for item in load_engagement(workspace).evidence}
    imported = tools.import_file("nuclei", str(NUCLEI_FIXTURE))
    if imported["status"] != "completed":
        raise VerifyError("The nuclei import did not complete.")
    evidence = [item.id for item in load_engagement(workspace).evidence if item.id not in before]
    with contextlib.redirect_stdout(io.StringIO()):
        code = cli.main(["draft-finding", str(workspace), "--title", "Git metadata exposed on the lab web server",
                         "--severity", "Medium", *(arg for item in evidence for arg in ("--evidence-id", item))])
    if code or not evidence:
        raise VerifyError("The finding could not be drafted from the nuclei evidence.")

    state["runs"] = {"completed": run["id"], "pending": pending["id"], "import": imported["id"]}
    save_state(base, state)
    return state


# serve ---------------------------------------------------------------------------------------------------------------

def wait_for_open_line(log: Path, process: subprocess.Popen, timeout: float = 60) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with contextlib.suppress(OSError):
            for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("Open: "):
                    return line.removeprefix("Open: ").strip()
        if process.poll() is not None:
            break
        time.sleep(0.2)
    raise VerifyError(f"The console printed no Open line; see {log}.")


def serve(base: Path, port: int, launch_port: int, host_name: str) -> str:
    from urllib.parse import parse_qs, urlsplit

    state = load_state(base)
    if not (base / WORKSPACE).is_dir():
        raise VerifyError("Run build first.")
    for role in ("console", "launcher"):
        entry = state["processes"].get(role)
        if entry and (identity := process_identity(entry["pid"])) and identity[0] and identity[1] == entry["started"]:
            raise VerifyError(f"The {role} from an earlier serve is still running; run teardown first.")
    log = made(base, state, CONSOLE_LOG)
    with log.open("w", encoding="utf-8") as handle:
        console, _ = spawn(base, state, "console", ["_console", str(base / WORKSPACE), str(port), host_name],
                           stdout=handle, stderr=subprocess.STDOUT)
    opened = urlsplit(wait_for_open_line(log, console))
    token = parse_qs(opened.query).get("token", [""])[0]
    _, line = spawn(base, state, "launcher", ["_launch", str(opened.port), str(launch_port)], stdin=token)
    if not line.isdigit():
        # Stop the console too, so serve can be run again with another --launch-port.
        stop_process(state["processes"]["console"])
        raise VerifyError(f"The launcher could not listen on {HOST}:{launch_port}; the console was stopped.")
    state["ports"].update(console=opened.port, launcher=int(line))
    save_state(base, state)
    return f"http://{HOST}:{line}/"


# teardown ------------------------------------------------------------------------------------------------------------

def teardown(base: Path) -> list[str]:
    state = load_state(base)
    report = [f"{role} (PID {entry['pid']}): {stop_process(entry)}" for role, entry in state["processes"].items()]
    for role, port in state.get("ports", {}).items():
        for number in port if isinstance(port, list) else [port]:
            if port_answers(number):
                report.append(f"port {number} ({role}) still answers")
    for name in state["made"]:
        path = base / name
        if path.is_dir():
            shutil.rmtree(path)
        elif path.exists():
            path.unlink()
        else:
            continue
        report.append(f"removed {path}")
    state_path(base).unlink()
    report.append(f"removed {state_path(base)}")
    if state.get("created_dir"):
        leftover = sorted(item.name for item in base.iterdir())
        if leftover:
            report.append(f"kept {base}: it also holds {', '.join(leftover)}")
        else:
            base.rmdir()
            report.append(f"removed {base}")
    return report


# Children ------------------------------------------------------------------------------------------------------------

def child_listen() -> None:
    server = socket.create_server((HOST, 0))
    print(server.getsockname()[1], flush=True)
    while True:
        connection, _ = server.accept()
        connection.close()


def child_console(workspace: str, port: str, host_name: str) -> int:
    from redteam_ai_toolkit import cli

    if host_name:
        # The Tasks screen names the console host; a placeholder keeps this machine's name out of screenshots.
        socket.gethostname = lambda: host_name
    return cli.main(["serve-ui", workspace, "--host", HOST, "--port", port])


def child_launch(console_port: str, launch_port: str) -> None:
    """Redirect to the console's launch URL, so the token never appears in the output an agent reads."""
    token = sys.stdin.readline().strip()
    target = f"http://{HOST}:{console_port}/?token={token}"

    class Launch(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(303)
            self.send_header("location", target)
            self.send_header("cache-control", "no-store")
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            return

    try:
        server = HTTPServer((HOST, int(launch_port)), Launch)
    except OSError:
        print("unavailable", flush=True)
        return
    print(server.server_port, flush=True)
    server.serve_forever()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="verify_console", description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("build", help="Create the documented engagement in a new or empty directory.").add_argument(
        "dir", type=Path)
    serve_parser = sub.add_parser("serve", help="Start the console on the built engagement and print its URL.")
    serve_parser.add_argument("dir", type=Path)
    serve_parser.add_argument("--port", type=int, default=8765, help="The console's port (default 8765).")
    serve_parser.add_argument("--launch-port", type=int, default=8800, help="The launch URL's port (default 8800).")
    serve_parser.add_argument("--host-name", default="", help="The console host name the Tasks screen shows.")
    sub.add_parser("teardown", help="Stop the processes and remove everything build and serve made.").add_argument(
        "dir", type=Path)
    sub.add_parser("_listen", help="internal: the open port the tcp-connect runs find")
    console = sub.add_parser("_console", help="internal: serve-ui")
    console.add_argument("workspace")
    console.add_argument("port")
    console.add_argument("host_name")
    launch = sub.add_parser("_launch", help="internal: the launch redirect")
    launch.add_argument("console_port")
    launch.add_argument("launch_port")
    args = parser.parse_args(argv)

    try:
        if args.command == "build":
            state = build(args.dir.resolve())
            print(f"Built {args.dir.resolve() / WORKSPACE}: scope {', '.join(SCOPE)}; {NODE['name']} at "
                  f"{NODE['address']}; tcp-connect on {HOST} ports {state['ports']['open']} (listener, open) and "
                  f"{', '.join(map(str, state['ports']['closed']))} (bound and closed); one run awaiting approval; "
                  "one nuclei import; one drafted finding.")
        elif args.command == "serve":
            print(f"Open: {serve(args.dir.resolve(), args.port, args.launch_port, args.host_name)}")
        elif args.command == "teardown":
            print("\n".join(teardown(args.dir.resolve())))
        elif args.command == "_listen":
            child_listen()
        elif args.command == "_console":
            return child_console(args.workspace, args.port, args.host_name)
        elif args.command == "_launch":
            child_launch(args.console_port, args.launch_port)
    except VerifyError as exc:
        print(f"verify_console: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
