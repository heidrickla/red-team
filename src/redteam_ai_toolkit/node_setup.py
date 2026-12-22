"""Set up the Ubuntu machine behind an execution node: sign in once with its password, leave the console's own SSH
key there, run packaging/node/provision.sh and check the result.

The password goes to ssh through a one-use askpass pipe and to sudo through the connection's standard input. It is
never stored, logged, or put on a command line or in the environment. Setup changes no scope, approval or autonomy
setting, and the machine's host key is pinned before the password is sent to it.
"""
from __future__ import annotations

import base64
import hashlib
import io
import re
import secrets
import shlex
import subprocess
import sys
import tarfile
import tempfile
import threading
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass, field
from multiprocessing import AuthenticationError
from multiprocessing.connection import Client, Listener
from pathlib import Path
from typing import Any, Callable, Iterator

from redteam_ai_toolkit import executors
from redteam_ai_toolkit.audit import utc_now
from redteam_ai_toolkit.execution_nodes import DEFAULT_ROOT, HOST_KEY_TYPES, NODE_FILES, ExecutionNode, host_key_line
from redteam_ai_toolkit.node_admin import assert_node_change, begin_update, check_node, find_node, keys_dir, save_node
from redteam_ai_toolkit.storage import load_engagement

STEPS = ("Sign in and check the machine", "Copy the setup files", "Install the tools", "Check the node")
# A finished node holds about 22 GB: the tools, the ZAP image and the trivy and grype databases.
MIN_FREE_GB = 25
# The provisioner downloads several gigabytes; a slow line still ends within this.
INSTALL_TIMEOUT = 3 * 3600
SIGN_IN_TIMEOUT = 60
COPY_TIMEOUT = 300
# Exit codes of the scripts below, clear of the ones ssh, sudo and provision.sh use.
NOT_UBUNTU, NO_SPACE, NO_SUDO, BUSY = 70, 71, 72, 75
ENDED = "Provisioner exit"
CHANGES = (
    "adds this console's own SSH key to the user's authorized_keys, so later sign-ins need no password",
    f"downloads and installs Docker, Python, Java and the pinned tools under {DEFAULT_ROOT}, about 22 GB in all",
    "adds the user to the docker group, which on that machine is as powerful as root",
)
NEXT_STEP = ("Tools stay off until you turn on Allow tool execution, and Allow network actions for tools that send "
             "traffic, under Settings, Agent autonomy.")

PASSWORD_LOGIN = ("-o", "BatchMode=no", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
                  "-o", "PreferredAuthentications=password,keyboard-interactive")

CHECK_SCRIPT = f"""
[ -r /etc/os-release ] && . /etc/os-release
arch=$(dpkg --print-architecture 2>/dev/null || uname -m)
if [ "${{ID:-}}" != ubuntu ] || [ "${{VERSION_ID:-}}" != 24.04 ] || [ "$arch" != amd64 ]; then
    echo "${{PRETTY_NAME:-an unknown system}} $arch"; exit {NOT_UBUNTU}
fi
free=$(df -Pk / | awk 'NR == 2 {{ print int($4 / 1048576) }}')
if [ ! -e {DEFAULT_ROOT}/node_manifest.toml ] && [ "$free" -lt {MIN_FREE_GB} ]; then
    echo "$free"; exit {NO_SPACE}
fi
if ! said=$(LC_ALL=C sudo -k -S -p '' true 2>&1); then echo "$said"; exit {NO_SUDO}; fi
"""


class SetupError(ValueError):
    """A setup that stopped, with the one sentence that says what to do."""


class PasswordRefused(SetupError):
    """The machine or its sudo refused the password; nothing was changed and another can be tried."""


class KeyNeeded(SetupError):
    """The person has to put the console's key on the machine, so the key is kept for the next try."""


@dataclass(frozen=True)
class HostKey:
    key: str
    fingerprint: str


# --- The password -------------------------------------------------------------------------------

@contextmanager
def _askpass(password: str) -> Iterator[dict[str, str]]:
    """The environment that makes ssh ask a helper for the password; the helper gets it once, over a private pipe."""
    with tempfile.TemporaryDirectory(prefix="redteam-askpass-") as folder:
        windows = sys.platform == "win32"
        address = rf"\\.\pipe\redteam-askpass-{secrets.token_hex(16)}" if windows else str(Path(folder) / "pipe")
        # The key only proves the helper is ours; it opens nothing once the pipe is closed.
        authkey = secrets.token_bytes(32)
        helper = Path(folder) / "askpass.py"
        helper.write_text(
            "import sys\nfrom multiprocessing.connection import Client\n"
            f"with Client({address!r}, authkey={authkey!r}) as pipe:\n"
            "    sys.stdout.buffer.write(pipe.recv_bytes() + b'\\n')\n", encoding="utf-8")
        if windows:
            program = Path(folder) / "askpass.cmd"
            program.write_text(f'@"{sys.executable}" -I "{helper}"\n', encoding="utf-8")
        else:
            program = Path(folder) / "askpass"
            program.write_text(f"#!/bin/sh\nexec {shlex.join([sys.executable, '-I', str(helper)])}\n", encoding="utf-8")
            program.chmod(0o700)

        listener = Listener(address, authkey=authkey)

        def answer() -> None:
            with suppress(OSError, EOFError, AuthenticationError), listener, listener.accept() as pipe:
                pipe.send_bytes(password.encode("utf-8"))

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        try:
            # Clients before OpenSSH 8.4 use the helper only when DISPLAY is set.
            yield {"SSH_ASKPASS": str(program), "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": "redteam"}
        finally:
            if thread.is_alive():
                # ssh never asked: take the answer ourselves, so the thread ends and the pipe closes.
                with suppress(OSError, EOFError, AuthenticationError), Client(address, authkey=authkey) as pipe:
                    pipe.recv_bytes()
            thread.join(timeout=5)


def _password(value: str) -> str:
    if len(value) > 1024 or any(ord(character) < 32 for character in value):
        raise SetupError("The password must be one line of at most 1024 characters.")
    return value


# --- One ssh call -------------------------------------------------------------------------------

def _ssh(target: executors.SshTarget, script: str, *, password: str | None = None, stdin: bytes = b"",
         timeout: int = SIGN_IN_TIMEOUT) -> subprocess.CompletedProcess[bytes]:
    """Run a script on the machine, signing in with the console's key, or with the password when one is given."""
    argv = target.ssh_argv(script, () if password is None else PASSWORD_LOGIN)

    def run(extra_env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout, check=False,
                                  env=executors.client_env() | extra_env, shell=False,
                                  start_new_session=sys.platform != "win32")
        except subprocess.TimeoutExpired as exc:
            raise SetupError(f"{target.address} stopped answering. Check the machine and its network, then try again.") from exc

    if password is None:
        return run({})
    with _askpass(password) as extra_env:
        return run(extra_env)


def _said(completed: subprocess.CompletedProcess[bytes]) -> str:
    return (completed.stdout + completed.stderr).decode("utf-8", "replace").strip()


def _refused(completed: subprocess.CompletedProcess[bytes]) -> bool:
    return completed.returncode == 255 and b"Permission denied" in completed.stderr


def _connection_error(target: executors.SshTarget, completed: subprocess.CompletedProcess[bytes]) -> SetupError:
    said = completed.stderr.decode("utf-8", "replace").strip()
    if "Host key verification failed" in said or "HOST IDENTIFICATION HAS CHANGED" in said:
        return SetupError(f"{target.address} no longer has the host key pinned for it. If you reinstalled the machine, "
                          "remove the node and add it again; if you did not, find out what answers at that address.")
    if "Permission denied" in said:
        return SetupError(f"{target.address} no longer accepts this node's SSH key for {target.user}. "
                          "Remove the node and add it again.")
    return SetupError(f"Could not sign in to {target.address} port {target.port}: {said.splitlines()[-1][:300] if said else 'no answer'}. "
                      "Check the address, the port, and that the machine is on and runs an SSH server "
                      "(sudo apt-get install openssh-server).")


# --- Steps --------------------------------------------------------------------------------------

def _connection(address: str, port: Any, username: str) -> tuple[str, int, str]:
    address = executors.ip_literal(address)
    try:
        port = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("The node SSH port must be a number.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("The node SSH port must be between 1 and 65535.")
    if not executors.USER_RE.fullmatch(username):
        raise ValueError("The node user must be a POSIX account name.")
    if username == "root":
        raise ValueError("Give an ordinary user that may use sudo, not root; the tools run as that user.")
    return address, port, username


def fingerprint(key: str) -> str:
    """The SHA256 form that ssh-keygen -l prints."""
    digest = hashlib.sha256(base64.b64decode(key.split()[1])).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def registered_node(workspace: Path, address: str, port: int) -> ExecutionNode | None:
    address = executors.ip_literal(address)
    return next((node for node in load_engagement(workspace).execution_nodes
                 if (node.address, node.port) == (address, int(port))), None)


def compare_command(host_key: HostKey) -> str:
    """What a person runs on the machine itself to see the same fingerprint."""
    kind = host_key.key.split()[0]
    name = "ed25519" if kind == "ssh-ed25519" else "rsa" if kind == "ssh-rsa" else "ecdsa"
    return f"ssh-keygen -lf /etc/ssh/ssh_host_{name}_key.pub"


def _refuse_registered(workspace: Path, address: str, port: int) -> None:
    if node := registered_node(workspace, address, port):
        raise ValueError(f"{address} port {port} is already {node.name} ({node.id}). Update that node instead.")


def read_host_key(workspace: Path, address: str, port: Any, username: str) -> HostKey:
    """Ask the machine for its host key, for a person to compare; no sign-in is attempted and nothing is pinned."""
    address, port, username = _connection(address, port, username)
    assert_node_change(workspace)
    _refuse_registered(workspace, address, port)
    with tempfile.TemporaryDirectory(prefix="redteam-hostkey-") as folder:
        known_hosts = Path(folder) / "known_hosts"
        target = executors.SshTarget(address, port, username, str(Path(folder) / "none"), str(known_hosts), DEFAULT_ROOT)
        argv = target.ssh_argv("true", ("-o", "StrictHostKeyChecking=accept-new", "-o", "HashKnownHosts=no",
                                        "-o", "PreferredAuthentications=none"))
        completed = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=SIGN_IN_TIMEOUT,
                                   check=False, env=executors.client_env(), shell=False)
        tokens = known_hosts.read_text(encoding="utf-8").split() if known_hosts.is_file() else []
    kinds = [index for index, token in enumerate(tokens[:-1]) if token in HOST_KEY_TYPES]
    if not kinds:
        raise _connection_error(target, completed)
    key = " ".join(tokens[kinds[0]:kinds[0] + 2])
    return HostKey(key, fingerprint(key))


def _make_key(path: Path) -> str:
    """The console's key for one machine, made once and kept; returns its public line."""
    public = path.with_name(path.name + ".pub")
    if not (path.is_file() and public.is_file()):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        completed = subprocess.run(
            [*executors.client("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-C", f"redteam-ai-{secrets.token_hex(6)}",
             "-f", str(path)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False,
            env=executors.client_env(), shell=False)
        if completed.returncode != 0:
            raise SetupError(f"ssh-keygen could not make a key: {completed.stderr.strip()[:300]}")
    return public.read_text(encoding="utf-8").strip()


def _add_key_script(public: str) -> str:
    line = shlex.quote(public)
    return (f'umask 077; mkdir -p "$HOME/.ssh" && keys="$HOME/.ssh/authorized_keys" && touch "$keys" || exit 1\n'
            f'grep -qxF -- {line} "$keys" && exit 0\n'
            f'[ -z "$(tail -c 1 "$keys")" ] || echo >> "$keys"\n'
            f"printf '%s\\n' {line} >> \"$keys\"\n")


def _take_key_back_script(public: str) -> str:
    return (f'keys="$HOME/.ssh/authorized_keys"; left=$(grep -vxF -- {shlex.quote(public)} "$keys"); '
            'if [ -n "$left" ]; then printf "%s\\n" "$left" > "$keys"; else : > "$keys"; fi')


def _check_machine(target: executors.SshTarget, password: str, *, sign_in: bool, then: str = "") -> None:
    """Check the system, its space and sudo before anything changes, then run `then` in the same sign-in."""
    completed = _ssh(target, CHECK_SCRIPT + then, password=password if sign_in else None,
                     stdin=password.encode("utf-8") + b"\n")
    said = _said(completed)
    if completed.returncode == 0:
        return
    if completed.returncode == NOT_UBUNTU:
        raise SetupError(f"The machine must run Ubuntu 24.04 on a 64-bit Intel or AMD processor; this one is {said}.")
    if completed.returncode == NO_SPACE:
        raise SetupError(f"The machine has {said} GB free and the tools need {MIN_FREE_GB} GB. Free some space and try again.")
    if completed.returncode == NO_SUDO:
        if "sudoers" in said or "not allowed" in said:
            raise SetupError(f"{target.user} may not use sudo there. On the machine, an administrator can run: "
                             f"sudo usermod -aG sudo {target.user}")
        raise PasswordRefused(f"sudo did not accept that password for {target.user}. Type it again."
                              if password else f"sudo asks {target.user} for a password. Type it and try again.")
    if sign_in and _refused(completed):
        raise PasswordRefused(f"The machine did not accept that password for {target.user}. Check the user and type it again.")
    if completed.returncode == 255:
        raise _connection_error(target, completed)
    raise SetupError(f"The machine could not be checked: {said[-300:]}")


def _sign_in(target: executors.SshTarget, public: str, password: str) -> bool:
    """Put the console's key on the machine unless it already works there; says whether this call added it."""
    probe = _ssh(target, "true")
    if probe.returncode == 0:
        _check_machine(target, password, sign_in=False)
        return False
    if not _refused(probe):
        raise _connection_error(target, probe)
    offered = re.search(rb"Permission denied \(([^)]*)\)", probe.stderr)
    if offered and not {b"password", b"keyboard-interactive"} & set(offered[1].split(b",")):
        raise KeyNeeded(f"This machine takes no passwords over SSH. Add this line to ~/.ssh/authorized_keys of "
                        f"{target.user} on it, then try again: {public}")
    if not password:
        raise SetupError(f"Type the password of {target.user} on that machine.")
    _check_machine(target, password, sign_in=True, then=_add_key_script(public))
    if _ssh(target, "true").returncode != 0:
        _ssh(target, _take_key_back_script(public), password=password)
        raise SetupError("The machine refuses SSH keys. Set PubkeyAuthentication yes in its sshd_config, then try again.")
    return True


def _setup_files() -> bytes:
    """The provisioner and its pins as a tar with LF line endings, whatever the console's checkout used."""
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as bundle:
        for path in (NODE_FILES / "provision.sh", NODE_FILES / "node_tools.py", *sorted((NODE_FILES / "tools").iterdir())):
            data = path.read_bytes().replace(b"\r\n", b"\n")
            info = tarfile.TarInfo(path.relative_to(NODE_FILES).as_posix())
            info.size, info.mode = len(data), 0o644
            bundle.addfile(info, io.BytesIO(data))
    return packed.getvalue()


def _copy(target: executors.SshTarget) -> str:
    completed = _ssh(target, 'd=$(mktemp -d /tmp/redteam-node.XXXXXX) && tar -xf - -C "$d" && echo "$d"',
                     stdin=_setup_files(), timeout=COPY_TIMEOUT)
    folder = completed.stdout.decode("utf-8", "replace").strip()
    if completed.returncode != 0 or not re.fullmatch(r"/tmp/redteam-node\.[A-Za-z0-9]{6}", folder):
        raise SetupError(f"The setup files could not be copied to the machine: {_said(completed)[-300:]}")
    return folder


def _install(target: executors.SshTarget, folder: str, password: str, log: Path, say: Callable[[str], None]) -> list[str]:
    """Run provision.sh under one sudo; returns the tools that did not install."""
    # sudo takes the password line, and the script gets no standard input, so an unread line reaches nothing.
    # The machine states the exit code itself: OpenSSH for Windows can fail while it closes a finished session.
    script = (f"trap 'rm -rf -- {folder}' EXIT; cd {folder} || exit 1; "
              "sudo -k -S -p '' -- sh -c 'exec </dev/null; exec flock -n -o -E "
              f"{BUSY} /run/lock/redteam-node-setup.lock bash provision.sh' 2>&1; echo \"{ENDED} $?\"")
    lines: list[str] = []
    code: int | None = None
    log.parent.mkdir(parents=True, exist_ok=True)
    process = subprocess.Popen(target.ssh_argv(script), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, env=executors.client_env(), shell=False)
    assert process.stdin is not None and process.stdout is not None
    expiry = threading.Timer(INSTALL_TIMEOUT, process.kill)
    expiry.start()
    try:
        # A client that already ended raises EINVAL on Windows and EPIPE elsewhere; its output says why.
        with suppress(OSError):
            process.stdin.write(password.encode("utf-8") + b"\n")
            process.stdin.close()
        with log.open("w", encoding="utf-8", buffering=1) as saved:
            for raw in process.stdout:
                line = raw.decode("utf-8", "replace").rstrip()
                saved.write(line + "\n")
                if ended := re.fullmatch(rf"{ENDED} (\d+)", line):
                    code = int(ended[1])
                    break
                lines = [*lines[-49:], line] if line else lines
                if line.startswith("Installing "):
                    say(line)
        with suppress(subprocess.TimeoutExpired):
            process.wait(timeout=10)
    finally:
        expiry.cancel()
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdout.close()
    failed = [line.removeprefix("FAILED ") for line in lines if line.startswith("FAILED ")]
    if code == 0 or failed:
        return failed
    if code == BUSY:
        raise SetupError("Another setup is still running on that machine. Wait for it to end, then update the node.")
    if code is None:
        raise SetupError("The connection to the machine broke while the tools were installing. Update the node to carry on; "
                         "what is already installed is kept.")
    raise SetupError(f"The installer stopped: {lines[-1][:300] if lines else f'exit {code}'}. Fix that and update the node; "
                     f"the full output is in {log}.")


# --- Whole setups -------------------------------------------------------------------------------

Report = Callable[[int, str], None]


def add_machine(workspace: Path, payload: dict[str, Any], password: str, report: Report) -> str:
    """Sign in, leave the console's key and register the node. A failure takes back the key it added."""
    address, port, username = _connection(str(payload.get("address", "")), payload.get("port", 22),
                                          str(payload.get("username", "")).strip())
    host_key = str(payload.get("host_key", ""))
    assert_node_change(workspace)
    _refuse_registered(workspace, address, port)
    report(0, "")
    # Named after the machine and user, so a second try finds the key a person was asked to install by hand.
    identity = keys_dir(workspace) / f"{address.replace(':', '-')}_{port}_{username}"
    kept = identity.is_file()
    added = False
    with tempfile.TemporaryDirectory(prefix="redteam-hostkey-") as folder:
        known_hosts = Path(folder) / "known_hosts"
        known_hosts.write_text(host_key_line(address, port, host_key), encoding="utf-8")
        target = executors.SshTarget(address, port, username, executors.config_path(str(identity), "The node SSH key file"),
                                     str(known_hosts), DEFAULT_ROOT)
        try:
            public = _make_key(identity)
            added = _sign_in(target, public, password)
            return save_node(workspace, {"name": payload.get("name") or default_name(workspace), "address": address,
                                         "port": port, "username": username, "identity_file": str(identity),
                                         "host_key": host_key})["id"]
        except BaseException as exc:
            if added:
                _ssh(target, _take_key_back_script(public))
            if not kept and not isinstance(exc, KeyNeeded):
                identity.unlink(missing_ok=True)
                identity.with_name(identity.name + ".pub").unlink(missing_ok=True)
            raise


def default_name(workspace: Path) -> str:
    names = {node.name for node in load_engagement(workspace).execution_nodes}
    return next(name for number in range(1, len(names) + 2) if (name := f"node-{number:02d}") not in names)


def install_tools(workspace: Path, node_id: str, password: str, report: Report) -> dict[str, Any]:
    """Run the provisioner on a registered node and check it; returns the node, its check and what failed to install."""
    node = find_node(load_engagement(workspace), node_id)
    target = executors.SshTarget.from_node(node)
    report(0, "")
    _check_machine(target, password, sign_in=False)
    begin_update(workspace, node_id)
    report(1, "")
    folder = _copy(target)
    report(2, "Installing Ubuntu packages")
    log = Path(workspace).resolve() / "execution-nodes" / node_id / "setup.log"
    failed = _install(target, folder, password, log, lambda line: report(2, line))
    report(3, "")
    controls = load_engagement(workspace).agent_controls
    return {**check_node(workspace, node_id), "failed": failed,
            "next_step": "" if controls.allow_tool_execution and controls.allow_network_actions else NEXT_STEP}


def set_up(workspace: Path, payload: dict[str, Any], password: str, report: Report) -> dict[str, Any]:
    """Add the machine in `payload`, or update the node its `id` names."""
    password = _password(password)
    node_id = str(payload.get("id") or "") or add_machine(workspace, payload, password, report)
    return install_tools(workspace, node_id, password, report)


# --- The console's background setup -------------------------------------------------------------

@dataclass
class SetupJob:
    """What the Nodes page shows of the setup it started; the password is never part of it."""

    kind: str
    name: str
    started_at: str
    state: str = "running"
    step: int = 0
    detail: str = ""
    error: str = ""
    failed: list[str] = field(default_factory=list)
    node_id: str = ""
    ready: bool = False
    warnings: list[str] = field(default_factory=list)
    steps: tuple[str, ...] = STEPS
    next_step: str = ""


_jobs: dict[str, SetupJob] = {}
_jobs_guard = threading.Lock()


def setup_status(workspace: Path) -> dict[str, Any] | None:
    with _jobs_guard:
        job = _jobs.get(str(Path(workspace).resolve()))
        return asdict(job) if job else None


def start_setup(workspace: Path, payload: dict[str, Any], password: str) -> dict[str, Any]:
    """Run set_up in the background, one at a time for each engagement."""
    key = str(Path(workspace).resolve())
    node_id = str(payload.get("id") or "")
    assert_node_change(workspace)
    if not node_id:
        payload = {**payload, **dict(zip(("address", "port", "username"), _connection(
            str(payload.get("address", "")), payload.get("port", 22), str(payload.get("username", "")).strip()), strict=True))}
    name = (find_node(load_engagement(workspace), node_id).name if node_id
            else str(payload.get("name") or default_name(workspace)))
    job = SetupJob("update" if node_id else "add", name, utc_now(), node_id=node_id)
    with _jobs_guard:
        if (running := _jobs.get(key)) and running.state == "running":
            raise ValueError(f"The setup of {running.name} is still running. Wait for it to end.")
        _jobs[key] = job

    def report(step: int, detail: str) -> None:
        with _jobs_guard:
            job.step, job.detail = step, detail

    def work() -> None:
        result: dict[str, Any] | None = None
        error = "The console hit an error of its own; the terminal it runs in shows it."
        try:
            result = set_up(workspace, {**payload, "name": name}, password, report)
        except (ValueError, OSError) as exc:
            error = str(exc) or type(exc).__name__
        finally:
            # Whatever ended it, the page learns of it and the engagement can start another setup.
            node = None if result or node_id else registered_node(workspace, payload["address"], payload["port"])
            with _jobs_guard:
                if result:
                    job.state, job.node_id, job.ready = "done", result["node"]["id"], result["result"]["ok"]
                    job.failed, job.warnings, job.next_step = result["failed"], result["result"]["warnings"], result["next_step"]
                else:
                    job.state, job.error, job.node_id = "failed", error, node.id if node else node_id

    threading.Thread(target=work, name="node-setup", daemon=True).start()
    return asdict(job)
