"""Where a process step runs.

An adapter describes a process with run-directory-relative paths; an executor
turns that into a command on its host, runs it, and returns its outputs to the
local run directory. Local and node execution share this interface, so the run
lifecycle in live_tools has one path.
"""
from __future__ import annotations

import errno
import ipaddress
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO, Any, Callable, NoReturn, Protocol

MAX_OUTPUT = 8 * 1024 * 1024
STREAMS = ("stdout.txt", "stderr.txt")
STREAM_CHUNK = 64 * 1024
# How long a finished process's pipes may stay open (a child that kept them) before its output is cut off.
DRAIN_SECONDS = 2.0
# Tools see only these variables, so console secrets such as provider API keys never reach them.
ENV_ALLOWLIST = (
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
    "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL", "TZ",
)
ENV_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_PART = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
# A bounded relative path: up to four segments, none of which can be "." or ".." or absolute.
OUTPUT_NAME_RE = re.compile(rf"{_PART}(?:/{_PART}){{0,3}}")
RESERVED_OUTPUTS = ("result.json", "run.json")
# The operating-system boundary that holds every process a step starts; a step succeeds only once it is empty.
JOB_OBJECT, SYSTEMD_SCOPE, SESSION = "job-object", "systemd-scope", "session"
SCOPE_RE = re.compile(r"rt-[0-9a-f]{32}-[0-9a-f]{8}\.scope")
# How long systemd-run may take to move itself into its scope before the step is refused.
JOIN_SECONDS = 10.0
_PROC = Path("/proc")
_CGROUPS = Path("/sys/fs/cgroup")


@dataclass(frozen=True)
class Binary:
    """An executable by name, accepted only when its version output matches `signature`."""

    name: str
    version_args: tuple[str, ...]
    signature: str


@dataclass(frozen=True)
class Output:
    name: str
    cap: int = MAX_OUTPUT
    required: bool = True


@dataclass(frozen=True)
class ProcessSpec:
    """One process: `binary` or `image`, with arguments that use run-directory-relative paths only.

    `check` runs on the console after the step succeeded and its outputs are local; raising stops
    the run before the next step starts. An image mounts the run directory at `container_dir`, and
    `container_user` is the uid the image expects; on a node it runs with the node user's group.
    `scratch_limit` raises the per-file size limit for tools that write large temporary files (an
    image scanner's docker-save tarball); declared outputs keep their own caps at fetch.
    """

    args: tuple[str, ...]
    binary: Binary | None = None
    image: str = ""
    outputs: tuple[Output, ...] = ()
    timeout: int = 60
    ok_exit_codes: frozenset[int] = frozenset({0})
    env: tuple[tuple[str, str], ...] = ()
    # A check runs on the console after its step; what it returns is kept in memory for publication.
    check: Callable[[Path], Any] | None = field(default=None, compare=False)
    container_dir: str = "/out"
    container_user: str = ""
    scratch_limit: int = 0


DOCKER = Binary("docker", ("--version",), r"Docker version \d")


def safe_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {name: os.environ[name] for name in ENV_ALLOWLIST if name in os.environ}
    for name, value in (extra or {}).items():
        if not ENV_NAME_RE.fullmatch(name) or "\0" in value:
            raise ValueError(f"Invalid environment variable for a tool: {name}")
        env[name] = value
    return env


def container_name(run_id: str) -> str:
    return f"rt-{run_id}"


def output_cap(spec_or_step: ProcessSpec | dict[str, Any]) -> int:
    caps = ([output.cap for output in spec_or_step.outputs] if isinstance(spec_or_step, ProcessSpec)
            else [output["cap"] for output in spec_or_step["outputs"]])
    return max([MAX_OUTPUT, *caps])


def file_limit(spec: ProcessSpec) -> int:
    """The size limit on any one file the process writes: the largest output cap, or its scratch limit."""
    return max(output_cap(spec), spec.scratch_limit)


def docker_args(spec: ProcessSpec, mount: str, run_id: str, *, user: str = "") -> list[str]:
    """Arguments after the docker executable; both executors use this so containers are bounded alike."""
    cap = file_limit(spec)
    if not re.fullmatch(r"/[A-Za-z0-9._/-]{1,100}", spec.container_dir) or ".." in spec.container_dir.split("/"):
        raise ValueError(f"Invalid container directory: {spec.container_dir}")
    return [
        "run", "--rm", "--pull", "never", "--name", container_name(run_id), "-v", f"{mount}:{spec.container_dir}",
        "-w", spec.container_dir,
        *(["--user", user] if user else []), "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--pids-limit", "256", "--memory", "2g", "--cpus", "2", "--ulimit", f"fsize={cap}:{cap}",
        spec.image, *spec.args,
    ]


class Handle(Protocol):
    boundary: str

    def poll(self) -> int | None: ...
    def kill(self) -> None: ...
    def sizes(self) -> dict[str, int]: ...


class Executor(Protocol):
    host: str

    def resolve(self, binary: Binary) -> str: ...
    def plan(self, spec: ProcessSpec, run_dir: Path, run_id: str) -> dict[str, Any]: ...
    def stage(self, run_id: str, run_dir: Path, names: list[str]) -> None: ...
    def spawn(self, step: dict[str, Any], run_dir: Path) -> Handle: ...
    def fetch(self, step: dict[str, Any], run_dir: Path) -> None: ...
    def stop(self, run_id: str, steps: list[dict[str, Any]]) -> None: ...
    def cleanup(self, run_id: str) -> None: ...


def plan_step(argv: list[str], spec: ProcessSpec, run_id: str) -> dict[str, Any]:
    """The serializable step stored in run.json; what the operator reviews is exactly what runs."""
    for output in spec.outputs:
        if not OUTPUT_NAME_RE.fullmatch(output.name) or output.name in RESERVED_OUTPUTS:
            raise ValueError(f"Invalid declared output name: {output.name}")
    safe_env(dict(spec.env))
    return {
        "argv": argv,
        "outputs": [{"name": item.name, "cap": item.cap, "required": item.required} for item in spec.outputs],
        "timeout": spec.timeout,
        "file_limit": file_limit(spec),
        "ok_exit_codes": sorted(spec.ok_exit_codes),
        "env": dict(spec.env),
        "container": container_name(run_id) if spec.image else "",
    }


def scope_name(run_id: str) -> str:
    """A step's systemd scope: its run ID, then a per-step suffix, since systemd keeps a finished scope's name
    loaded for a moment and a later step could not reuse it (measured: 20 of 30 immediate reuses refused)."""
    return f"rt-{run_id}-{secrets.token_hex(4)}.scope"


def scope_available() -> bool:
    """A systemd user manager this process can reach: systemd-run, and the manager's runtime directory and bus."""
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    return (sys.platform.startswith("linux") and bool(shutil.which("systemd-run")) and bool(runtime)
            and (Path(runtime) / "systemd").is_dir() and (Path(runtime) / "bus").exists())


def local_boundary() -> str:
    """The boundary a console-host step runs in; the session is the fallback for development hosts without systemd."""
    if sys.platform == "win32":
        return JOB_OBJECT
    return SYSTEMD_SCOPE if scope_available() else SESSION


def scope_command(unit: str, argv: list[str], env: dict[str, str]) -> list[str]:
    """argv run inside a new systemd user scope, with exactly `env` (env -i drops the bus variables systemd-run needs)."""
    if "=" in argv[0]:
        raise ValueError("A tool path containing '=' cannot run inside a systemd scope.")
    systemd_run, env_program = shutil.which("systemd-run"), shutil.which("env")
    if not systemd_run or not env_program:
        raise ValueError("systemd-run or env is missing on the console host.")
    return [systemd_run, "--user", "--scope", "--collect", "--quiet", f"--unit={unit}", "--", env_program, "-i",
            *(f"{name}={value}" for name, value in env.items()), *argv]


def stream_caps(step: dict[str, Any]) -> dict[str, int]:
    """Every file a step may leave in the run directory with its cap; streams are always capped."""
    return {name: MAX_OUTPUT for name in STREAMS} | {output["name"]: output["cap"] for output in step["outputs"]}


_signature_cache: dict[tuple[str, str, int, int], bool] = {}

# A process starts suspended on Windows so it joins its job before it can start a child outside it.
_CREATE_SUSPENDED = 0x00000004
_PROCESS_JOB_ACCESS = 0x0001 | 0x0100 | 0x0800  # PROCESS_TERMINATE | PROCESS_SET_QUOTA | PROCESS_SUSPEND_RESUME

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _NTDLL = ctypes.WinDLL("ntdll")
    _KERNEL32.CreateJobObjectW.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
    _KERNEL32.CreateJobObjectW.restype = wintypes.HANDLE
    _KERNEL32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _KERNEL32.OpenProcess.restype = wintypes.HANDLE
    _KERNEL32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    _KERNEL32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
    _KERNEL32.QueryInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
                                                    wintypes.LPDWORD)
    _KERNEL32.CloseHandle.argtypes = (wintypes.HANDLE,)
    # Documented resume needs the main thread's handle, which Popen closes; NtResumeProcess resumes by process.
    _NTDLL.NtResumeProcess.argtypes = (wintypes.HANDLE,)
    _NTDLL.NtResumeProcess.restype = ctypes.c_long

    class _JobAccounting(ctypes.Structure):
        _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                    ("ThisPeriodTotalUserTime", ctypes.c_int64), ("ThisPeriodTotalKernelTime", ctypes.c_int64),
                    ("TotalPageFaultCount", wintypes.DWORD), ("TotalProcesses", wintypes.DWORD),
                    ("ActiveProcesses", wintypes.DWORD), ("TotalTerminatedProcesses", wintypes.DWORD)]


def _group_flags() -> dict[str, Any]:
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | _CREATE_SUSPENDED}
    return {"start_new_session": True}


def _cgroup_gone(exc: OSError) -> bool:
    """True when a scope's cgroup file went away, either removed (ENOENT) or being removed (ENODEV).

    systemd deletes an empty scope, and in that window the directory entry is still there while the kernel answers a
    read or write of a cgroup file with ENODEV. A scope that is going away holds no process. Any other error,
    such as a read-only cgroup tree, is a real failure and is not hidden.
    """
    return isinstance(exc, FileNotFoundError) or exc.errno in (errno.ENOENT, errno.ENODEV)


class _Group:
    """Every local process a step started: a Windows job object, a systemd user scope, or the POSIX session.

    A child outlives its parent inside the group, so Stop still reaches it and completion can wait for it.
    The job allows no breakaway and is not killed when its handle closes, so a console crash leaves tools
    running as before. A scope's cgroup holds children that call setsid; a session does not.
    """

    def __init__(self, process: subprocess.Popen[bytes], scope: str = "") -> None:
        self.pid = process.pid
        self._job = 0
        self._cgroup: Path | None = None
        if scope:
            self._cgroup = _scope_cgroup(process.pid, scope)
        elif sys.platform == "win32":
            job = _KERNEL32.CreateJobObjectW(None, None)
            if not job:
                raise ctypes.WinError(ctypes.get_last_error())
            self._job = job
            handle = _KERNEL32.OpenProcess(_PROCESS_JOB_ACCESS, False, process.pid)
            try:
                if not handle or not _KERNEL32.AssignProcessToJobObject(job, handle):
                    error = ctypes.WinError(ctypes.get_last_error())
                    self.close()
                    raise error
                status = _NTDLL.NtResumeProcess(handle)
                if status:
                    self.close()
                    raise OSError(f"Resuming the tool process failed with NTSTATUS {status & 0xFFFFFFFF:#010x}.")
            finally:
                if handle:
                    _KERNEL32.CloseHandle(handle)

    def _scope_occupied(self) -> bool:
        assert self._cgroup is not None
        try:
            return bool((self._cgroup / "cgroup.procs").read_text(encoding="ascii").strip())
        except OSError as exc:  # systemd removes an empty scope's cgroup
            if _cgroup_gone(exc):
                return False
            raise

    def alive(self) -> bool:
        if self._cgroup is not None:
            return self._scope_occupied()
        if sys.platform == "win32":
            info = _JobAccounting()
            if not _KERNEL32.QueryInformationJobObject(self._job, 1, ctypes.byref(info), ctypes.sizeof(info), None):
                raise ctypes.WinError(ctypes.get_last_error())
            return bool(info.ActiveProcesses)
        return bool(_session_members(self.pid))

    def kill(self) -> None:
        if sys.platform == "win32" and self._cgroup is None:
            if self._job and not _KERNEL32.TerminateJobObject(self._job, 1):
                raise ctypes.WinError(ctypes.get_last_error())
            return
        # Kill until nothing is left; a session has no atomic kill, so each round signals the members it lists.
        deadline = time.monotonic() + STOP_GRACE_SECONDS
        while True:
            if self._cgroup is not None:
                try:
                    (self._cgroup / "cgroup.kill").write_text("1", encoding="ascii")
                except OSError as exc:
                    if _cgroup_gone(exc):
                        return
                    raise
                # Read the cgroup itself: a stop must not depend on the liveness query whose failure it answers.
                left = self._scope_occupied()
            else:
                members = _session_members(self.pid)
                for pid in members:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):  # ended, or a setuid member the deadline reports
                        pass
                left = bool(members)
            if not left:
                return
            if time.monotonic() > deadline:
                where = self._cgroup.name if self._cgroup is not None else f"session {self.pid}"
                raise OSError(f"Processes were still in {where} after it was killed.")
            time.sleep(0.02)

    def close(self) -> None:
        if sys.platform == "win32" and self._job:
            _KERNEL32.CloseHandle(self._job)
            self._job = 0


def _session_members(session: int) -> list[int]:
    """The processes of a session that have not ended. A zombie has ended, and an orphan stays one for good under
    a PID 1 that never reaps (a CI job container), so it is not counted. A child that left the process group but
    not the session still is."""
    members = []
    for entry in _PROC.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            fields = (entry / "stat").read_bytes().rpartition(b")")[2].split()
        except (FileNotFoundError, ProcessLookupError):  # it ended while the list was read
            continue
        if fields and fields[0] not in (b"Z", b"X") and fields[3] == str(session).encode():
            members.append(int(entry.name))
    return members


def _scope_cgroup(pid: int, scope: str) -> Path:
    """The scope's cgroup once systemd-run has moved itself into it; an exit before that means the scope never started.

    An unreaped process keeps its last cgroup, marked "(deleted)" once systemd removed it, so a fast tool still counts.
    """
    deadline = time.monotonic() + JOIN_SECONDS
    while True:
        path = (_PROC / str(pid) / "cgroup").read_text(encoding="utf-8").strip().partition("::")[2]
        path = path.removesuffix(" (deleted)")
        if path.endswith(f"/{scope}"):
            return _CGROUPS / path.lstrip("/")
        state = (_PROC / str(pid) / "stat").read_text(encoding="utf-8").rpartition(")")[2].split()[0]
        if state in ("Z", "X") or time.monotonic() > deadline:
            raise OSError(f"The tool did not start inside its systemd scope {scope}; see stderr.txt.")
        time.sleep(0.01)


class _Streams:
    """stdout.txt and stderr.txt in the local run directory, appended across steps, each held under its cap.

    The process writes to pipes, never to the files: one reader thread per pipe copies at most the
    stream's remaining room, so no burst can leave a file over its cap. Past the cap the rest is
    read and dropped, and the next poll stops the process and fails the step. A step completes only
    when both readers reached end of file without error and no process of its group is left, on the
    console and on the host the tool ran on. Any error while supervising stops the group and fails the step.
    """

    process: subprocess.Popen[bytes]
    boundary: str = ""

    def __init__(self, step: dict[str, Any], run_dir: Path) -> None:
        self.step = step
        self.run_dir = run_dir
        caps = stream_caps(step)
        self.caps = {name: caps[name] for name in STREAMS}
        self._lock = threading.Lock()
        self._files: dict[str, IO[bytes]] = {name: (run_dir / name).open("ab") for name in STREAMS}
        self._written = {name: os.fstat(handle.fileno()).st_size for name, handle in self._files.items()}
        self._readers: list[threading.Thread] = []
        self._group: _Group | None = None
        self._overflow = ""
        self._errors: dict[str, str] = {}
        self._eof: set[str] = set()
        self._failure = ""
        self._closed = False
        self._killed = False
        self._settled = False
        self._exited_at: float | None = None

    def _popen(self, argv: list[str], env: dict[str, str], scope: str = "") -> None:
        try:
            self.process = subprocess.Popen(argv, cwd=self.run_dir, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                            stderr=subprocess.PIPE, env=env, shell=False, **_group_flags())
        except OSError:
            self._close(wait=0)
            raise
        try:
            self._group = _Group(self.process, scope)
        except OSError:
            self.process.kill()
            self.process.communicate(timeout=15)
            self._close(wait=0)
            raise
        for name, pipe in zip(STREAMS, (self.process.stdout, self.process.stderr)):
            assert pipe is not None
            reader = threading.Thread(target=self._copy, args=(name, pipe), name=f"rt-{name}", daemon=True)
            reader.start()
            self._readers.append(reader)

    def _copy(self, name: str, pipe: IO[bytes]) -> None:
        try:
            with pipe:
                while chunk := pipe.read1(STREAM_CHUNK):  # type: ignore[attr-defined]
                    with self._lock:
                        if self._closed or self._overflow or self._errors:
                            continue
                        room = max(self.caps[name] - self._written[name], 0)
                        if room:
                            self._files[name].write(chunk[:room])
                            self._files[name].flush()
                            self._written[name] += min(room, len(chunk))
                        if len(chunk) > room:
                            self._overflow = name
        except BaseException as exc:  # recorded so the next poll fails the step instead of losing evidence silently
            with self._lock:
                self._errors[name] = f"{type(exc).__name__}: {exc}"
            return
        with self._lock:
            self._eof.add(name)

    def _close(self, wait: float = DRAIN_SECONDS) -> None:
        """Wait up to `wait` seconds for the readers to reach end of file, then stop writing and close the files."""
        deadline = time.monotonic() + wait
        for reader in self._readers:
            reader.join(max(deadline - time.monotonic(), 0))
        with self._lock:
            self._closed = True
            for handle in self._files.values():
                handle.close()
        if self._group is not None:
            self._group.close()

    def _fail(self, message: str) -> NoReturn:
        """Stop the whole group and raise `message`; every later poll raises it again."""
        self._failure = self._failure or message
        try:
            self.kill()
        except Exception as exc:  # the first failure stays the reason the step failed
            raise ValueError(f"{self._failure}; stopping the process failed: {exc}") from exc
        raise ValueError(f"{self._failure}, so the process was stopped.")

    def _check_failure(self) -> None:
        with self._lock:
            overflow, errors = self._overflow, dict(self._errors)
        if self._failure:
            self._fail(self._failure)
        if overflow:
            self._fail(f"Tool output exceeded its size limit: {overflow} reached its cap of {self.caps[overflow]} bytes")
        if errors:
            self._fail("Reading the tool's output failed: " + "; ".join(f"{name}: {error}" for name, error in sorted(errors.items())))

    def poll(self) -> int | None:
        try:
            return self._poll()
        except Exception as exc:
            if self._failure:
                raise
            self._fail(f"Supervising the tool failed: {type(exc).__name__}: {exc}")

    def _poll(self) -> int | None:
        self._check_failure()
        code = self.process.poll()
        if code is None or self._closed:
            return code
        # The step ends when its output and its group do: both pipes at end of file and no process left.
        if self._exited_at is None:
            self._exited_at = time.monotonic()
        for reader in self._readers:
            reader.join(0.05)
        self._check_failure()
        with self._lock:
            open_streams = [name for name in STREAMS if name not in self._eof]
        assert self._group is not None
        if not open_streams and not any(reader.is_alive() for reader in self._readers) and not self._group.alive():
            self._close(wait=0)
            self._check_failure()
            self._settle()
            self._settled = True
            return code
        if time.monotonic() - self._exited_at < DRAIN_SECONDS:
            return None
        if open_streams:
            self._fail(f"{' and '.join(open_streams)} {'was' if len(open_streams) == 1 else 'were'} still open "
                       f"{DRAIN_SECONDS:g} seconds after the tool exited, held by a process it started")
        self._fail(f"A process the tool started was still running {DRAIN_SECONDS:g} seconds after the tool exited")

    def kill(self) -> None:
        """Stop every process of the step and close the handle; a step that ended has none left, so it is a no-op."""
        if self._killed or self._settled:
            return
        self._killed = True
        self._stop()

    def _settle(self) -> None:
        """Raise unless no process of the step is left on the host it ran on; the console's group is already empty."""

    def _stop(self) -> None:
        raise NotImplementedError

    def sizes(self) -> dict[str, int]:
        with self._lock:
            written = dict(self._written)
        return {name: written[name] if name in written else
                ((self.run_dir / name).stat().st_size if (self.run_dir / name).is_file() else 0)
                for name in stream_caps(self.step)}


class LocalProcess(_Streams):
    def __init__(self, step: dict[str, Any], run_dir: Path) -> None:
        super().__init__(step, run_dir)
        self.boundary = local_boundary()
        planned = step.get("boundary", self.boundary)
        if planned != self.boundary:
            self._close(wait=0)
            raise ValueError(f"This step was planned to run in a {planned} boundary, but this host offers "
                             f"{self.boundary}; prepare the run again.")
        argv, env, scope = step["argv"], safe_env(step["env"]), ""
        if self.boundary == SYSTEMD_SCOPE:
            scope = step.get("scope") or scope_name(secrets.token_hex(16))
            if not SCOPE_RE.fullmatch(scope):
                self._close(wait=0)
                raise ValueError(f"Invalid systemd scope name: {scope}")
            # systemd-run reaches the user manager through these; env -i keeps them from the tool.
            argv = scope_command(scope, argv, env)
            env = env | {name: os.environ[name] for name in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
                         if name in os.environ}
        self._popen(argv, env, scope)

    def _stop(self) -> None:
        # The whole group, even after the tool exited: tools such as testssl.sh and docker clients start children.
        try:
            assert self._group is not None
            self._group.kill()
            if self.process.poll() is None:
                self.process.kill()
            if self.step.get("container"):
                docker = self.step["argv"][0]
                subprocess.run([docker, "rm", "-f", self.step["container"]], stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=30, check=False, env=safe_env())
            self.process.wait(timeout=15)
        finally:
            self._close()


class LocalExecutor:
    """Runs on the console host; the run directory is the engagement's own."""

    host = "console"

    def resolve(self, binary: Binary) -> str:
        path = self.find(binary)
        if not path:
            raise ValueError(f"{binary.name} is not installed on the console host, or it is not the expected program. "
                             "Install it, use an execution node, or import its saved output.")
        return path

    def find(self, binary: Binary) -> str:
        """The verified executable path, or '' when it is missing or is a different program of the same name."""
        path = shutil.which(binary.name)
        if not path:
            return ""
        stat = Path(path).stat()
        key = (binary.name, path, stat.st_mtime_ns, stat.st_size)
        if key not in _signature_cache:
            try:
                probe = subprocess.run([path, *binary.version_args], stdin=subprocess.DEVNULL, capture_output=True,
                                       timeout=10, check=False, env=safe_env())
                text = (probe.stdout + probe.stderr).decode("utf-8", "replace")
                _signature_cache[key] = bool(re.search(binary.signature, text))
            except (OSError, subprocess.TimeoutExpired):
                _signature_cache[key] = False
        return path if _signature_cache[key] else ""

    def plan(self, spec: ProcessSpec, run_dir: Path, run_id: str) -> dict[str, Any]:
        if spec.image:
            argv = [self.resolve(DOCKER), *docker_args(spec, str(run_dir), run_id)]
        elif spec.binary is not None:
            argv = [self.resolve(spec.binary), *spec.args]
        else:
            raise ValueError("A process step needs a binary or an image.")
        boundary = local_boundary()
        return plan_step(argv, spec, run_id) | {"boundary": boundary,
                                                 "scope": scope_name(run_id) if boundary == SYSTEMD_SCOPE else ""}

    def stage(self, run_id: str, run_dir: Path, names: list[str]) -> None:
        return None

    def spawn(self, step: dict[str, Any], run_dir: Path) -> Handle:
        for output in step["outputs"]:
            (run_dir / output["name"]).parent.mkdir(parents=True, exist_ok=True)
        return LocalProcess(step, run_dir)

    def fetch(self, step: dict[str, Any], run_dir: Path) -> None:
        return None

    def stop(self, run_id: str, steps: list[dict[str, Any]]) -> None:
        """End the scopes a run left behind when the process that started them is gone (recovery after a crash)."""
        if not any(step.get("boundary") == SYSTEMD_SCOPE for step in steps) or not scope_available():
            return None
        completed = subprocess.run(["sh", "-c", scope_stop(run_id)], stdin=subprocess.DEVNULL, capture_output=True,
                                   text=True, timeout=CONTROL_TIMEOUT, check=False)
        if completed.returncode != 0:
            raise RuntimeError(completed.stderr.strip()[:300] or f"scope stop exited {completed.returncode}")
        return None

    def cleanup(self, run_id: str) -> None:
        # Local runs write only into the engagement's run directory, which is the evidence; no scratch to remove.
        return None


# --- Execution nodes over SSH -------------------------------------------------------------------

SSH_RUNNERS = ("ssh", "vmware-ssh")
USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
RUN_ID_RE = re.compile(r"[0-9a-f]{32}")
NODE_ROOT_RE = re.compile(r"/[A-Za-z0-9._/-]{1,200}")
BINARY_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
# POSIX ulimit -f counts 512-byte blocks; dash, Ubuntu's /bin/sh, follows it (bash outside POSIX mode uses 1 KiB).
ULIMIT_BLOCK = 512
STOP_GRACE_SECONDS = 2
FETCH_TIMEOUT = 600
CONTROL_TIMEOUT = 60


# Win32-OpenSSH 9.5 exits 255 without a word when PROGRAMDATA is unset; the client needs it, tools never do.
CLIENT_ENV = ("PROGRAMDATA",)


def client_env() -> dict[str, str]:
    return safe_env() | {name: os.environ[name] for name in CLIENT_ENV if name in os.environ}


def node_path(root: str) -> str:
    return f"{root}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def client(name: str) -> list[str]:
    """The OpenSSH client program; on Windows always the system Win32-OpenSSH, never a PATH lookalike."""
    if sys.platform == "win32":
        path = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "OpenSSH" / f"{name}.exe"
        if not path.is_file():
            raise ValueError(f"The Windows OpenSSH client ({name}.exe) is not installed; add the OpenSSH Client feature.")
        return [str(path)]
    found = shutil.which(name)
    if not found:
        raise ValueError(f"The OpenSSH client program {name} is not installed on the console host.")
    return [found]


def config_path(value: str, label: str) -> str:
    # ssh expands % tokens in both options and splits unquoted values on spaces; a quote cannot be escaped.
    if not value or any(character in value for character in '%"') or any(ord(character) < 32 for character in value):
        raise ValueError(f"{label} must be a file path without %, double quotes or control characters.")
    return value


def ip_literal(value: str) -> str:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError as exc:
        raise ValueError("An execution node address must be an IP literal; hostnames are never resolved.") from exc


def node_root(value: str) -> str:
    root = value.rstrip("/")
    if not NODE_ROOT_RE.fullmatch(root) or ".." in PurePosixPath(root).parts:
        raise ValueError("The node working directory must be an absolute path of letters, digits, ., _, - and /.")
    return root


@dataclass(frozen=True)
class SshTarget:
    """One node's connection: an IP literal with a pinned host key and a key file; nothing is resolved."""

    address: str
    port: int
    user: str
    identity_file: str
    known_hosts: str
    root: str

    @classmethod
    def from_node(cls, node: Any) -> SshTarget:
        address = ip_literal(node.address)
        port = int(getattr(node, "port", 22) or 22)
        if not 1 <= port <= 65535:
            raise ValueError("The node SSH port must be between 1 and 65535.")
        if not USER_RE.fullmatch(node.username or ""):
            raise ValueError("The node username must be a POSIX account name.")
        known_hosts = config_path(getattr(node, "known_hosts_file", ""), "The pinned known_hosts file")
        if not Path(known_hosts).is_file():
            raise ValueError("Pin the node's host key first; its known_hosts file under the engagement is missing.")
        identity = config_path(getattr(node, "identity_file", ""), "The node SSH key file")
        return cls(address, port, node.username, identity, known_hosts, node_root(node.working_directory))

    def options(self) -> list[str]:
        return [
            "-F", "none",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", f'UserKnownHostsFile="{self.known_hosts}"',
            "-o", "GlobalKnownHostsFile=none",
            "-o", "IdentitiesOnly=yes",
            "-o", "UpdateHostKeys=no",
            "-o", "ClearAllForwardings=yes",
            "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=4",
            "-o", "LogLevel=ERROR",
            "-i", self.identity_file,
        ]

    def ssh_argv(self, script: str, first: tuple[str, ...] = ()) -> list[str]:
        # ssh keeps the first value it is given for an option, so `first` overrides the ones below; only setup uses it.
        # sshd hands the remote command to the login shell as one string, so it is exactly one shell-quoted word list.
        return [*client("ssh"), *first, *self.options(), "-T", "-p", str(self.port), "--", f"{self.user}@{self.address}",
                shlex.join(["sh", "-c", script])]

    def scp_argv(self, sources: list[str], target: str) -> list[str]:
        return [*client("scp"), *self.options(), "-q", "-P", str(self.port), "--", *sources, target]

    def remote(self, path: str) -> str:
        host = f"[{self.address}]" if ":" in self.address else self.address
        return f"{self.user}@{host}:{path}"

    def run_dir(self, run_id: str) -> str:
        if not RUN_ID_RE.fullmatch(run_id):
            raise ValueError("Invalid tool run ID.")
        return f"{self.root}/runs/{run_id}"

    def call(self, script: str, timeout: int = CONTROL_TIMEOUT) -> subprocess.CompletedProcess[str]:
        return subprocess.run(self.ssh_argv(script), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout, check=False, env=client_env(),
                              shell=False)

    def copy(self, sources: list[str], target: str, cwd: Path) -> None:
        completed = subprocess.run(self.scp_argv(sources, target), cwd=cwd, stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, encoding="utf-8", errors="replace",
                                   timeout=FETCH_TIMEOUT, check=False, env=client_env(), shell=False)
        if completed.returncode != 0:
            raise RuntimeError(f"Copy to or from node {self.address} failed: {completed.stderr.strip()[:300]}")


# Runs first inside the scope: it records the scope's name, so a step whose scope never started cannot pass,
# and it declines to start once Stop has marked the run, so Stop needs no wait for a scope still starting.
SCOPE_ENTRY = 'printf %s "$0" > .scope && [ ! -e .stopped ] && exec "$@"'


def run_script(node_dir: str, argv: list[str], timeout: int, cap: int, env: dict[str, str], root: str,
               scope: str) -> str:
    """The remote command: the file-size cap, then the tool inside the step's own systemd user scope.

    `exec systemd-run --scope` moves the session's process into the scope's cgroup before the tool starts,
    so every process the tool starts stays there whatever it does with its session or its stdio.
    TMPDIR is the run's own .tmp, so the run directory's removal takes the tools' temporary files too.
    stdin is /dev/null: the ssh session's stdin is a pipe that never closes, so a tool reading it would hang.
    """
    if not SCOPE_RE.fullmatch(scope):
        raise ValueError(f"Invalid systemd scope name: {scope}")
    blocks = -(-cap // ULIMIT_BLOCK)
    words = [f"PATH={node_path(root)}", "LANG=C.UTF-8", f"TMPDIR={node_dir}/.tmp",
             *(f"{name}={value}" for name, value in env.items()), "timeout", "-k", "5", str(int(timeout)), *argv]
    return " && ".join([
        shlex.join(["cd", node_dir]),
        "mkdir -p .tmp",
        f"ulimit -f {blocks}",
        shlex.join(["exec", "systemd-run", "--user", "--scope", "--collect", "--quiet", f"--unit={scope}", "--",
                    "sh", "-c", SCOPE_ENTRY, scope, "env", "-i"]) + ' "HOME=$HOME" ' + shlex.join(words) + " </dev/null",
    ])


def settle_script(node_dir: str, scope: str) -> str:
    """Print `ended` once the step's scope holds no process, `left <n>` if some remain DRAIN_SECONDS after the tool
    exited, or `unstarted` if the tool never ran inside it. Exit 4 when systemd cannot be asked."""
    quoted = shlex.quote(scope)
    return (
        f"cd {shlex.quote(node_dir)} || exit 3; "
        f'[ "$(cat .scope 2>/dev/null)" = {quoted} ] || {{ echo unstarted; exit 0; }}; '
        "i=0; while :; do "
        f"cg=$(systemctl --user show -p ControlGroup --value {quoted}) || exit 4; "
        'f="/sys/fs/cgroup$cg/cgroup.procs"; '
        'if [ -z "$cg" ] || [ ! -e "$f" ]; then echo ended; exit 0; fi; '
        'n=$(wc -l < "$f") || n=unknown; '
        'if [ "$n" = 0 ]; then echo ended; exit 0; fi; '
        f'if [ $i -ge {int(DRAIN_SECONDS * 10)} ]; then echo "left $n"; exit 0; fi; '
        "i=$((i+1)); sleep 0.1; done"
    )


def scope_stop(run_id: str) -> str:
    """End every scope of the run: TERM, a grace, KILL, stop, then confirm none is active. Exit 4 otherwise."""
    if not RUN_ID_RE.fullmatch(run_id):
        raise ValueError("Invalid tool run ID.")
    pattern = shlex.quote(f"rt-{run_id}-*.scope")
    listed = f"systemctl --user list-units --plain --no-legend {pattern}"
    failed = '{ echo "systemd could not list or stop the scopes of this run" >&2; exit 4; }'
    return (
        f"u=$({listed} --all) || {failed}; "
        'if [ -n "$u" ]; then '
        f"systemctl --user kill --signal=SIGTERM {pattern}; sleep {STOP_GRACE_SECONDS}; "
        f"systemctl --user kill --signal=SIGKILL {pattern}; systemctl --user stop {pattern}; "
        f'u=$({listed} --state=active,activating,deactivating) || {failed}; [ -z "$u" ] || {failed}; '
        "fi; "
    )


def cleanup_script(node_dir: str) -> str:
    """Stop anything still in the run's scopes, then remove its directory; the directory stays if a scope does."""
    return scope_stop(PurePosixPath(node_dir).name) + shlex.join(["rm", "-rf", "--", node_dir])


def stop_script(node_dir: str, containers: list[str]) -> str:
    """Mark the run stopped, end its scopes, then remove its containers, which run under dockerd rather than a scope."""
    removals = "".join(f"docker rm -f {shlex.quote(name)} >/dev/null 2>&1; " for name in containers)
    return (
        f"touch -- {shlex.quote(node_dir + '/.stopped')} 2>/dev/null; "
        + scope_stop(PurePosixPath(node_dir).name)
        + f"{removals}true"
    )


def list_script(node_dir: str, names: list[str], containers: list[str]) -> str:
    """Print `name<TAB>size` for each declared output that is a regular file reached without a symlink."""
    removals = "".join(f"docker rm -f {shlex.quote(name)} >/dev/null 2>&1; " for name in containers)
    quoted = " ".join(shlex.quote(name) for name in names)
    loop = (f"for n in {quoted}; do "
            'if [ -f "$n" ] && [ "$(realpath -e -- "$n")" = "$root/$n" ]; then '
            'printf \'%s\\t%s\\n\' "$n" "$(stat -c %s -- "$n")"; fi; done; ') if names else ""
    return f"{removals}cd {shlex.quote(node_dir)} || exit 3; root=$(pwd -P); {loop}true"


class SshProcess(_Streams):
    """The local ssh client running one step; its stdout and stderr are the tool's."""

    boundary = SYSTEMD_SCOPE

    def __init__(self, target: SshTarget, step: dict[str, Any], run_dir: Path) -> None:
        super().__init__(step, run_dir)
        self.target = target
        # Steps planned before file_limit or scopes existed carry only their output caps and no scope name.
        limit = step.get("file_limit") or output_cap(step)
        self.scope = step.get("scope") or scope_name(PurePosixPath(step["node_dir"]).name)
        try:
            script = run_script(step["node_dir"], step["argv"], step["timeout"], limit, step["env"], target.root,
                                self.scope)
        except ValueError:
            self._close(wait=0)
            raise
        self._popen(target.ssh_argv(script), client_env())

    def _settle(self) -> None:
        completed = self.target.call(settle_script(self.step["node_dir"], self.scope))
        verdict = completed.stdout.strip()
        if completed.returncode == 0 and verdict == "ended":
            return
        where = f"on node {self.target.address}"
        if completed.returncode == 0 and verdict == "unstarted":
            self._fail(f"The tool did not start inside its process boundary {where}; see stderr.txt")
        if completed.returncode == 0 and verdict.startswith("left "):
            self._fail(f"A process the tool started was still running {where} {DRAIN_SECONDS:g} seconds after the tool exited")
        self._fail(f"Checking whether the tool's processes ended {where} failed (ssh exit {completed.returncode}): "
                   f"{completed.stderr.strip()[:300]}")

    def _stop(self) -> None:
        # The client first so no more output arrives, then the remote group, which outlives a dropped session, then
        # anything the client left on the console holding its pipes.
        try:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait(timeout=15)
            stop_remote(self.target, self.step["node_dir"], [self.step["container"]] if self.step.get("container") else [])
        finally:
            try:
                assert self._group is not None
                self._group.kill()
            finally:
                self._close()


def stop_remote(target: SshTarget, node_dir: str, containers: list[str]) -> None:
    completed = target.call(stop_script(node_dir, containers), timeout=CONTROL_TIMEOUT)
    if completed.returncode != 0:
        raise RuntimeError(f"Could not stop the run on node {target.address}: {completed.stderr.strip()[:300]}")


class SshExecutor:
    """Runs on an execution node: stage inputs, spawn over ssh, fetch declared outputs, all joined by <root>/runs/<id>."""

    def __init__(self, node: Any) -> None:
        self.node = node
        self.target = SshTarget.from_node(node)
        self.host = node.name
        self.address = self.target.address

    def resolve(self, binary: Binary) -> str:
        if not BINARY_NAME_RE.fullmatch(binary.name):
            raise ValueError(f"{binary.name} is not a node program name.")
        version = (getattr(self.node, "binaries", None) or {}).get(binary.name)
        if version is None or not re.search(binary.signature, version):
            raise ValueError(f"{binary.name} on node {self.node.id} is missing or not the expected version; "
                             "provision the node and run its health check.")
        return f"{self.target.root}/bin/{binary.name}"

    def plan(self, spec: ProcessSpec, run_dir: Path, run_id: str) -> dict[str, Any]:
        node_dir = self.target.run_dir(run_id)
        if spec.image:
            if spec.image not in (getattr(self.node, "images", None) or []):
                raise ValueError(f"Image {spec.image} is not verified on node {self.node.id}; run its health check.")
            argv = [self.resolve(DOCKER), *docker_args(spec, node_dir, run_id, user=self._container_user(spec))]
        elif spec.binary is not None:
            argv = [self.resolve(spec.binary), *spec.args]
        else:
            raise ValueError("A process step needs a binary or an image.")
        return plan_step(argv, spec, run_id) | {"node_dir": node_dir, "boundary": SYSTEMD_SCOPE,
                                                 "scope": scope_name(run_id)}

    def _container_user(self, spec: ProcessSpec) -> str:
        """The image's own uid when it names one, so its home stays writable, always with the node user's group."""
        run_user = getattr(self.node, "run_user", "")
        if not re.fullmatch(r"\d+:\d+", run_user):
            raise ValueError(f"Node {self.node.id} has not reported its user; run its health check.")
        if not spec.container_user:
            return run_user
        if not spec.container_user.isdigit():
            raise ValueError("container_user must be a numeric uid.")
        return f"{spec.container_user}:{run_user.split(':')[1]}"

    def stage(self, run_id: str, run_dir: Path, names: list[str]) -> None:
        node_dir = self.target.run_dir(run_id)
        for name in names:
            if not OUTPUT_NAME_RE.fullmatch(name) or "/" in name:
                raise ValueError(f"Invalid staged input name: {name}")
        # Group-writable so a container running as the image's uid with the node user's group can write outputs.
        completed = self.target.call(f"mkdir -p -m 0770 {shlex.quote(node_dir)}")
        if completed.returncode != 0:
            raise RuntimeError(f"Could not create the run directory on node {self.address}: {completed.stderr.strip()[:300]}")
        if names:
            self.target.copy([f"./{name}" for name in names], self.target.remote(node_dir + "/"), run_dir)

    def spawn(self, step: dict[str, Any], run_dir: Path) -> Handle:
        return SshProcess(self.target, step, run_dir)

    def fetch(self, step: dict[str, Any], run_dir: Path) -> None:
        """Copy each declared output that exists back; a file over its cap is refused before and after the copy."""
        caps = {output["name"]: output["cap"] for output in step["outputs"] if output["name"] not in STREAMS}
        containers = [step["container"]] if step.get("container") else []
        completed = self.target.call(list_script(step["node_dir"], sorted(caps), containers))
        if completed.returncode != 0:
            raise RuntimeError(f"Could not list outputs on node {self.address}: {completed.stderr.strip()[:300]}")
        present: dict[str, int] = {}
        for line in completed.stdout.splitlines():
            name, _, size = line.partition("\t")
            if name in caps and size.isdigit():
                present[name] = int(size)
        for name, size in sorted(present.items()):
            if size > caps[name]:
                raise ValueError(f"Tool output exceeded its size limit: {name}.")
            local = run_dir / name
            local.parent.mkdir(parents=True, exist_ok=True)
            self.target.copy([self.target.remote(f"{step['node_dir']}/{name}")], f"./{name}", run_dir)
            if local.is_file() and local.stat().st_size > caps[name]:
                local.unlink()
                raise ValueError(f"Tool output exceeded its size limit: {name}.")

    def stop(self, run_id: str, steps: list[dict[str, Any]]) -> None:
        stop_remote(self.target, self.target.run_dir(run_id), [step["container"] for step in steps if step.get("container")])

    def cleanup(self, run_id: str) -> None:
        """End anything left in the run's scopes, then remove <root>/runs/<id>: staged inputs, raw outputs already
        fetched, and the tools' temporary files."""
        completed = self.target.call(cleanup_script(self.target.run_dir(run_id)), timeout=CONTROL_TIMEOUT)
        if completed.returncode != 0:
            raise RuntimeError(f"Could not remove the run directory on node {self.address}: {completed.stderr.strip()[:300]}")


def executor_for(node: Any | None) -> Executor:
    """The executor for an execution node, or the console host when node is None."""
    if node is None:
        return LocalExecutor()
    runner = getattr(getattr(node, "runner_type", None), "value", str(getattr(node, "runner_type", "")))
    if runner in SSH_RUNNERS:
        return SshExecutor(node)
    raise ValueError(f"Managed runs on {runner} execution nodes are not available in this build.")
