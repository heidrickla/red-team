"""Static analysis of native binaries with Ghidra, run by Red-Team itself.

Red-Team starts Ghidra's headless analyzer on a copy of the artifact, as a background job under
``<workspace>/ghidra/jobs/<job_id>``, and reads what the export script (``ghidra_scripts/ExportAnalysis.java``)
wrote: the functions with their callees, the decompiled C of up to :data:`MAX_DECOMPILED` of them, the
printable strings and the imports. The ``ghidra_*`` MCP tools and the ``ghidra-*`` CLI commands are thin
wrappers over this module. Nothing is sent to a target or to any other host; Ghidra runs offline with a
scrubbed environment, at low priority, with a deadline.

The headless analyzer is found, in order, at ``GHIDRA_HEADLESS``, on ``PATH`` as ``analyzeHeadless`` and at
``/opt/redteam/bin/analyzeHeadless`` (where the node provisioner links the pinned release). It needs a JDK on
``PATH`` (or ``JAVA_HOME``).

Lifecycle: :func:`analyze` copies one workspace file in and returns a job id at once; :func:`job` reads the
state (queued, running, done, failed, cancelled or interrupted); the read functions answer only for a done
job. ``interrupted`` is a job whose process vanished without an exit code (a reboot or a kill), and the file
must be uploaded again.

Rules enforced here, whatever the caller asks:

* The artifact is a path relative to the workspace. An absolute path, a ``..`` part, a symlink that leaves the
  workspace, a non-file and anything over :data:`MAX_ARTIFACT` are refused before a byte is read.
* Job ids and function addresses are checked against strict patterns, and a job id only ever names a folder
  under the workspace's own ``ghidra/jobs``.
* At most :data:`MAX_RUNNING` analyses run at once, and one past :data:`DEADLINE_SECONDS` is stopped.
* Every answer is clipped to :data:`MAX_RESPONSE` (96 KB) with an explicit truncation note.
* The attack-surface score is deterministic and documented in :func:`score_function`; its answer says it is a
  review prior and never proves a vulnerability.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

from redteam_ai_toolkit.audit import utc_now
from redteam_ai_toolkit.storage import load_engagement

ENV_HEADLESS = "GHIDRA_HEADLESS"
ENV_RETENTION = "GHIDRA_RETENTION_DAYS"
DEFAULT_HEADLESS = "/opt/redteam/bin/analyzeHeadless"
SCRIPT_NAME = "ExportAnalysis.java"
SCRIPT_DIR = Path(__file__).with_name("ghidra_scripts")
MAX_ARTIFACT = 256 * 1024 * 1024
MAX_RESPONSE = 96 * 1024
MAX_DECOMPILED = 4000
DECOMPILE_SECONDS = 60
ANALYSIS_SECONDS_PER_FILE = 1800
DEADLINE_SECONDS = 3600
MAX_RUNNING = 2
JOB_ID = re.compile(r"^gh_[0-9a-f]{12}$")
ADDRESS = re.compile(r"^(?:0x)?[0-9A-Fa-f]{1,16}$")
BANDS = ("critical", "high", "medium", "low")
CATEGORIES = ("memory-safety", "command-execution", "parsing", "crypto", "indirect-calls", "jni")
STATUSES = ("queued", "running", "done", "failed", "cancelled", "interrupted")
SURFACE_NOTE = ("The attack-surface score is a review prior: it ranks where to read first and never proves a "
                "vulnerability. Confirm each candidate in the decompilation.")
EXPORT_FILES = ("functions.jsonl", "strings.jsonl", "imports.json", "decompiled.jsonl", "done.json")


class GhidraError(Exception):
    """A configuration, request or job failure, worded for the caller."""


# -- finding Ghidra --------------------------------------------------------------------------------------------

def headless_path() -> Path:
    explicit = os.environ.get(ENV_HEADLESS, "").strip()
    for candidate in (explicit, shutil.which("analyzeHeadless") or "", DEFAULT_HEADLESS):
        if candidate and os.access(candidate, os.X_OK) and Path(candidate).is_file():
            return Path(candidate)
    raise GhidraError("Ghidra is not installed here: analyzeHeadless was not found. Set "
                      f"{ENV_HEADLESS}, or provision the node's pinned ghidra release.")


def _real_launcher(path: Path) -> Path:
    """The Ghidra launcher a provisioner wrapper script points at, or the path itself."""
    real = path.resolve()
    try:
        if real.stat().st_size < 4096:
            for line in real.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("exec "):
                    words = shlex.split(line)
                    if len(words) > 1 and Path(words[1]).is_file():
                        return Path(words[1]).resolve()
    except (OSError, ValueError):
        pass
    return real


def _java_banner() -> str:
    java = shutil.which("java")
    if not java:
        home = os.environ.get("JAVA_HOME", "")
        java = str(Path(home) / "bin" / "java") if home else ""
    if not java or not os.access(java, os.X_OK):
        raise GhidraError("No JDK was found. Ghidra needs a JDK on PATH or JAVA_HOME.")
    try:
        done = subprocess.run([java, "-version"], capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GhidraError(f"java -version failed: {exc}") from exc
    first = (done.stderr or done.stdout).strip().splitlines()
    return first[0] if first else "java"


def ghidra_version(launcher: Path) -> str:
    properties = launcher.parent.parent / "Ghidra" / "application.properties"
    try:
        for line in properties.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("application.version="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return "unknown"


def retention_days() -> int:
    try:
        return max(1, min(int(os.environ.get(ENV_RETENTION, "14")), 365))
    except ValueError:
        return 14


# -- answers ---------------------------------------------------------------------------------------------------

def clip(value: Any) -> Any:
    """The JSON as is when it fits :data:`MAX_RESPONSE`, else a dict holding the clipped text and a truncation note."""
    text = json.dumps(value, indent=1, default=str)
    if len(text) <= MAX_RESPONSE:
        return value
    omitted = len(text) - MAX_RESPONSE
    return {"truncated": True, "omitted_bytes": omitted, "partial_json": text[:MAX_RESPONSE],
            "note": f"The answer was clipped at {MAX_RESPONSE // 1024} KB ({omitted} bytes omitted). "
                    "Narrow the query (a filter, a higher min_length, a smaller limit or a later offset) instead of re-reading it."}


def _bounded(name: str, value: int | None, low: int, high: int, default: int | None = None) -> int | None:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise GhidraError(f"{name} is a whole number from {low} to {high}.")
    return value


def _address(address: str) -> str:
    if not isinstance(address, str) or not ADDRESS.match(address.strip()):
        raise GhidraError("An address is hexadecimal, such as 0x401000.")
    text = address.strip().lower()
    return text if text.startswith("0x") else "0x" + text


# -- jobs ------------------------------------------------------------------------------------------------------

def jobs_root(workspace: Path) -> Path:
    return workspace / "ghidra" / "jobs"


def _job_dir(workspace: Path, job_id: str) -> Path:
    if not isinstance(job_id, str) or not JOB_ID.match(job_id):
        raise GhidraError("A job id looks like gh_ followed by 12 hex digits.")
    folder = jobs_root(workspace) / job_id
    if not (folder / "meta.json").is_file():
        raise GhidraError(f"No Ghidra job {job_id} here. Jobs expire after {retention_days()} days or on a restart of the workspace.")
    return folder


def _meta(folder: Path) -> dict[str, Any]:
    return json.loads((folder / "meta.json").read_text(encoding="utf-8"))


def _write_meta(folder: Path, meta: dict[str, Any]) -> None:
    tmp = folder / f"meta.json.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    tmp.write_text(json.dumps(meta, indent=1), encoding="utf-8")
    tmp.replace(folder / "meta.json")


def _process_state(pid: int) -> str:
    """The kernel's one-letter state for the process, or "" when it does not exist."""
    try:
        return Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace").rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return ""


def _alive(pid: int, folder: Path) -> bool:
    """True for a live process that is this job's: not a zombie, and its command line, when it has one, names the folder.

    A process that is in the middle of exec (`nice` becoming `sh`) reads an empty command line while it runs, so an
    empty one is not evidence that the process is gone; a zombie or a missing entry is. A non-empty command line
    without the folder means the pid now belongs to something else.
    """
    state = _process_state(pid)
    if state in ("", "Z", "X"):
        return False
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    return not raw or str(folder).encode() in raw


def _log_tail(folder: Path) -> str:
    try:
        text = (folder / "ghidra.log").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(text.strip().splitlines()[-12:])[-2000:]


def _state(folder: Path) -> dict[str, Any]:
    """The job's current state, settled from the exit-code file, the export marker and whether the process lives."""
    meta = _meta(folder)
    if meta.get("status") in ("done", "failed", "cancelled", "interrupted"):
        return meta
    code_file = folder / "exit_code"
    pid = int(meta.get("pid", 0))
    if code_file.is_file():
        code = code_file.read_text(encoding="utf-8").strip()
        if code == "0" and (folder / "export" / "done.json").is_file():
            meta.update(status="done", finished_at=utc_now())
            meta["summary"] = json.loads((folder / "export" / "done.json").read_text(encoding="utf-8"))
        elif code == "0":
            meta.update(status="failed", finished_at=utc_now(), error="Ghidra finished but the export did not complete.",
                        log_tail=_log_tail(folder))
        elif meta.get("cancelled"):
            meta.update(status="cancelled", finished_at=utc_now())
        else:
            meta.update(status="failed", finished_at=utc_now(), error=f"Ghidra exited with code {code}.", log_tail=_log_tail(folder))
    elif pid and _alive(pid, folder):
        if time.time() - float(meta.get("started_epoch", time.time())) > DEADLINE_SECONDS:
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                pass
            meta.update(status="failed", finished_at=utc_now(), error=f"The analysis passed its {DEADLINE_SECONDS // 60}-minute deadline and was stopped.",
                        log_tail=_log_tail(folder))
        else:
            return {**meta, "status": "running"}
    elif code_file.is_file():
        return _state(folder)  # the process exited and wrote its code between the first check and the liveness check
    elif meta.get("cancelled"):
        meta.update(status="cancelled", finished_at=utc_now())
    else:
        meta.update(status="interrupted", finished_at=utc_now(), error="The analysis process is gone with no exit code.")
    _write_meta(folder, meta)
    return meta


def _running(workspace: Path) -> int:
    root = jobs_root(workspace)
    if not root.is_dir():
        return 0
    count = 0
    for folder in root.iterdir():
        if (folder / "meta.json").is_file() and _state(folder).get("status") == "running":
            count += 1
    return count


def _prune(workspace: Path) -> None:
    root = jobs_root(workspace)
    if not root.is_dir():
        return
    cutoff = time.time() - retention_days() * 86400
    for folder in root.iterdir():
        meta_file = folder / "meta.json"
        if folder.is_dir() and JOB_ID.match(folder.name) and meta_file.is_file() and meta_file.stat().st_mtime < cutoff:
            if _state(folder).get("status") != "running":
                shutil.rmtree(folder, ignore_errors=True)


def resolve_artifact(workspace: Path, relative: str) -> Path:
    """The file a relative path names inside the workspace, or a refusal."""
    if not isinstance(relative, str) or not relative.strip():
        raise GhidraError("Give the artifact's path relative to the run directory.")
    candidate = Path(relative)
    if candidate.is_absolute() or ".." in candidate.parts or "\x00" in relative:
        raise GhidraError("The artifact path must be relative to the run directory, with no '..' part.")
    root = workspace.resolve()
    path = (root / candidate).resolve()
    if root != path and root not in path.parents:
        raise GhidraError("The artifact resolves outside the run directory.")
    if jobs_root(root) in path.parents:
        raise GhidraError("The artifact cannot be inside Ghidra's own job folders.")
    if not path.is_file():
        raise GhidraError(f"No file at {relative} in the run directory.")
    size = path.stat().st_size
    if size == 0 or size > MAX_ARTIFACT:
        raise GhidraError(f"The artifact must be between 1 byte and {MAX_ARTIFACT // (1024 * 1024)} MiB (it is {size} bytes).")
    return path


def status(workspace: Path | None = None) -> Any:
    """Whether Ghidra can run here: version, JDK and capabilities. If this fails, report it and stop."""
    launcher = _real_launcher(headless_path())
    banner = _java_banner()
    info: dict[str, Any] = {
        "health": "ok", "version": ghidra_version(launcher), "java": banner, "headless": str(launcher),
        "capabilities": ["analyze", "functions", "decompile", "strings", "attack-surface"],
        "limits": {"max_artifact_mib": MAX_ARTIFACT // (1024 * 1024), "max_running": MAX_RUNNING,
                   "max_decompiled_functions": MAX_DECOMPILED, "deadline_minutes": DEADLINE_SECONDS // 60},
        "retention_days": retention_days(),
    }
    if workspace is not None:
        info["running"] = _running(workspace)
    return clip(info)


def analyze(workspace: Path, relative: str) -> Any:
    """Start analysing one artifact and return ``{job_id, status}``. The same file twice makes two jobs; keep the id."""
    if load_engagement(workspace).agent_controls.stopped:
        raise GhidraError("The engagement is stopped.")
    path = resolve_artifact(workspace, relative)
    launcher = headless_path()
    _java_banner()
    _prune(workspace)
    if _running(workspace) >= MAX_RUNNING:
        raise GhidraError(f"{MAX_RUNNING} analyses are already running. Poll them with ghidra_job and try again when one is done.")
    job_id = "gh_" + secrets.token_hex(6)
    folder = jobs_root(workspace) / job_id
    (folder / "input").mkdir(parents=True)
    (folder / "export").mkdir()
    (folder / "home").mkdir()
    (folder / "project").mkdir()
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", path.name)[:100] or "artifact.bin"
    copy = folder / "input" / safe_name
    digest = hashlib.sha256()
    with path.open("rb") as source, copy.open("wb") as target:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
            target.write(block)
    argv = [str(launcher), str(folder / "project"), "analysis", "-import", str(copy),
            "-scriptPath", str(SCRIPT_DIR), "-postScript", SCRIPT_NAME, str(folder / "export"), str(MAX_DECOMPILED),
            str(DECOMPILE_SECONDS), "-deleteProject", "-analysisTimeoutPerFile", str(ANALYSIS_SECONDS_PER_FILE)]
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(folder / "home"), "LANG": "C.UTF-8",
           **{key: os.environ[key] for key in ("JAVA_HOME",) if key in os.environ}}
    log = (folder / "ghidra.log").open("wb")
    process = subprocess.Popen(  # noqa: S603 - argv is built here from fixed pieces and a copy inside the job folder
        ["nice", "-n", "10", "sh", "-c", '"$@"; echo $? > "$0"', str(folder / "exit_code"), *argv],
        cwd=folder, env=env, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
    log.close()
    _write_meta(folder, {"job_id": job_id, "status": "running", "file": path.name, "bytes": copy.stat().st_size,
                         "sha256": digest.hexdigest(), "pid": process.pid, "started_at": utc_now(),
                         "started_epoch": time.time()})
    return clip({"job_id": job_id, "status": "running", "file": path.name, "bytes": copy.stat().st_size,
                 "sha256": digest.hexdigest()})


def cancel(workspace: Path, job_id: str) -> Any:
    folder = _job_dir(workspace, job_id)
    meta = _state(folder)
    if meta.get("status") != "running":
        return clip({"job_id": job_id, "status": meta.get("status")})
    meta = _meta(folder)
    meta["cancelled"] = True
    _write_meta(folder, meta)
    try:
        os.killpg(int(meta["pid"]), signal.SIGTERM)
    except OSError:
        pass
    return clip({"job_id": job_id, "status": "cancelling"})


def job(workspace: Path, job_id: str) -> Any:
    """Poll a job. Poll until ``done``; ``interrupted`` means the process vanished and the file must be uploaded again."""
    folder = _job_dir(workspace, job_id)
    meta = _state(folder)
    out = {key: meta[key] for key in ("job_id", "status", "file", "bytes", "sha256", "started_at", "finished_at", "error",
                                       "log_tail", "summary") if key in meta}
    if meta.get("status") == "interrupted":
        out["note"] = "The analysis process disappeared (a restart or a kill). Upload the artifact again for a new job."
    return clip(out)


def _done(workspace: Path, job_id: str) -> Path:
    folder = _job_dir(workspace, job_id)
    state = _state(folder).get("status")
    if state != "done":
        raise GhidraError(f"Job {job_id} is {state}, not done. Poll ghidra_job until it is done.")
    return folder / "export"


def _lines(path: Path) -> Any:
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.strip():
                    try:
                        yield json.loads(line)
                    except ValueError:
                        continue
    except OSError:
        return


def functions(workspace: Path, job_id: str, *, query: str = "", offset: int | None = None, limit: int | None = None) -> Any:
    export = _done(workspace, job_id)
    start = _bounded("offset", offset, 0, 10_000_000, 0)
    size = _bounded("limit", limit, 1, 1000, 100)
    wanted = query.strip().lower()[:200]
    matched = []
    for item in _lines(export / "functions.jsonl"):
        if wanted and wanted not in f"{item.get('name', '')} {item.get('display', '')} {item.get('address', '')}".lower():
            continue
        matched.append({"address": item.get("address"), "name": item.get("name"), "size": item.get("size"),
                        "external": item.get("external"), "thunk": item.get("thunk"), "callers": item.get("callers"),
                        "callees": len(item.get("callees", []))})
    return clip({"job_id": job_id, "total": len(matched), "offset": start, "functions": matched[start:start + size]})


def decompile(workspace: Path, job_id: str, address: str) -> Any:
    export = _done(workspace, job_id)
    wanted = _address(address)
    for item in _lines(export / "decompiled.jsonl"):
        if str(item.get("address", "")).lower() == wanted:
            return clip({"job_id": job_id, "address": item["address"], "name": item.get("name"),
                         "pseudocode": item.get("pseudocode", "")})
    known = any(str(item.get("address", "")).lower() == wanted for item in _lines(export / "functions.jsonl"))
    raise GhidraError(f"No decompilation at {wanted}: " + ("the function is external, a thunk, or past the decompile cap or failed."
                                                          if known else "no function starts at that address."))


def strings(workspace: Path, job_id: str, *, min_length: int | None = None, offset: int | None = None,
            limit: int | None = None) -> Any:
    export = _done(workspace, job_id)
    shortest = _bounded("min_length", min_length, 1, 4096, 4)
    start = _bounded("offset", offset, 0, 10_000_000, 0)
    size = _bounded("limit", limit, 1, 1000, 200)
    matched = [{"address": item.get("address"), "length": item.get("length"), "value": item.get("value")}
               for item in _lines(export / "strings.jsonl") if int(item.get("length", 0)) >= shortest]
    return clip({"job_id": job_id, "min_length": shortest, "total": len(matched), "offset": start,
                 "strings": matched[start:start + size]})


# -- attack-surface score --------------------------------------------------------------------------------------

# Calls a function makes, by category, with the points each adds (once per distinct call).
_CALL_WEIGHTS: dict[str, dict[str, int]] = {
    "memory-safety": {"gets": 40, "strcpy": 25, "strcat": 25, "sprintf": 25, "vsprintf": 25, "wcscpy": 25, "lstrcpy": 25,
                      "scanf": 15, "sscanf": 15, "fscanf": 15, "memcpy": 10, "memmove": 10, "strncpy": 8, "strncat": 8,
                      "alloca": 10, "realloc": 5, "free": 3},
    "command-execution": {"system": 40, "popen": 35, "execl": 35, "execlp": 35, "execle": 35, "execv": 35, "execvp": 35,
                          "execve": 35, "winexec": 35, "shellexecutea": 35, "shellexecutew": 35, "createprocessa": 35,
                          "createprocessw": 35, "dlopen": 10},
    "parsing": {"recv": 15, "recvfrom": 15, "recvmsg": 15, "read": 12, "fread": 12, "fgets": 12, "readfile": 15,
                "wsarecv": 15, "accept": 10, "getenv": 10, "getline": 10},
    "crypto": {"md5": 15, "md5_init": 15, "sha1": 15, "sha1_init": 15, "des_ecb_encrypt": 15, "rc4": 15, "rand": 15,
               "srand": 15, "crypt": 15, "aes_encrypt": 8, "aes_decrypt": 8, "evp_encryptinit_ex": 5,
               "evp_decryptinit_ex": 5, "evp_digestinit_ex": 5},
}
_NAME_HINTS = ("parse", "decode", "deserial", "unpack", "handle", "process_", "dispatch", "request")
_INDIRECT = re.compile(r"\(\*+\s*\(code \*+\)|\(\*+\(code \*+\)")
BAND_FLOORS = (("critical", 70), ("high", 45), ("medium", 20), ("low", 1))


def _normal(name: str) -> str:
    text = name.lower().removeprefix("__imp_").removeprefix("_imp_").removeprefix("<external>::")
    text = re.sub(r"(@plt|\.plt|@@.*|@\d+)$", "", text)
    return text.lstrip("_")


def score_function(name: str, callees: list[str], pseudocode: str) -> tuple[int, list[dict[str, Any]]]:
    """A deterministic review score from 0 to 100 and the reasons behind it.

    Each distinct risky call a function makes adds its weight in its category (memory-safety, command-execution,
    parsing, crypto). A name that starts ``Java_`` adds 30 in ``jni`` and ``JNI_OnLoad`` 20. A name that says
    parse, decode, unpack, handle, dispatch or request adds 10 in ``parsing``. Each indirect call in the
    pseudocode adds 4 in ``indirect-calls``, up to 20. The sum is capped at 100.
    """
    seen = {_normal(callee) for callee in callees}
    reasons: list[dict[str, Any]] = []
    for category, weights in _CALL_WEIGHTS.items():
        for call, points in weights.items():
            if call in seen:
                reasons.append({"category": category, "trigger": f"calls {call}", "points": points})
    lowered = name.lower()
    if name.startswith("Java_"):
        reasons.append({"category": "jni", "trigger": "JNI entry point", "points": 30})
    elif name == "JNI_OnLoad":
        reasons.append({"category": "jni", "trigger": "JNI_OnLoad", "points": 20})
    if any(hint in lowered for hint in _NAME_HINTS):
        reasons.append({"category": "parsing", "trigger": "name suggests it handles input", "points": 10})
    indirect = len(_INDIRECT.findall(pseudocode))
    if indirect:
        reasons.append({"category": "indirect-calls", "trigger": f"{indirect} indirect call(s)", "points": min(indirect * 4, 20)})
    return min(sum(item["points"] for item in reasons), 100), reasons


def band_of(score: int) -> str:
    return next((band for band, floor in BAND_FLOORS if score >= floor), "none")


def _surface(export: Path) -> list[dict[str, Any]]:
    cached = export / "surface.json"
    if cached.is_file():
        return json.loads(cached.read_text(encoding="utf-8"))
    code = {str(item.get("address", "")).lower(): str(item.get("pseudocode", "")) for item in _lines(export / "decompiled.jsonl")}
    ranked = []
    for item in _lines(export / "functions.jsonl"):
        if item.get("external") or item.get("thunk"):
            continue
        address = str(item.get("address", ""))
        score, reasons = score_function(str(item.get("name", "")), [str(c) for c in item.get("callees", [])], code.get(address.lower(), ""))
        if score:
            ranked.append({"address": address, "name": item.get("name"), "score": score, "band": band_of(score),
                           "categories": sorted({reason["category"] for reason in reasons}), "reasons": reasons})
    ranked.sort(key=lambda row: (-row["score"], row["address"]))
    cached.write_text(json.dumps(ranked), encoding="utf-8")
    return ranked


def attack_surface(workspace: Path, job_id: str, *, band: str = "", category: str = "", min_score: int | None = None,
                   limit: int | None = None) -> Any:
    if band and band not in BANDS:
        raise GhidraError("band is critical, high, medium or low.")
    if category and category not in CATEGORIES:
        raise GhidraError("category is " + ", ".join(CATEGORIES) + ".")
    floor = _bounded("min_score", min_score, 0, 100, 0)
    size = _bounded("limit", limit, 1, 500, 25)
    rows = [row for row in _surface(_done(workspace, job_id))
            if (not band or row["band"] == band) and (not category or category in row["categories"]) and row["score"] >= floor]
    return clip({"job_id": job_id, "total": len(rows), "functions": rows[:size], "note": SURFACE_NOTE})
