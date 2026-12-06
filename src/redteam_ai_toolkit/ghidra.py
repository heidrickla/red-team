"""Static analysis of native binaries through a Ghidra sidecar.

Red-Team does not run Ghidra. A sidecar service next to it does: it takes an uploaded binary, analyses it in
Ghidra headless as a job, and answers read queries about the finished job. This module is the client, and
the ``ghidra_*`` tools in the MCP server and the CLI are thin wrappers over it. The sidecar's address comes from
``GHIDRA_SIDECAR_URL`` (``http://host:port``), with an optional bearer token in ``GHIDRA_SIDECAR_TOKEN``. With no
address set, every call fails with a plain "not configured" error and nothing leaves the host.

The sidecar's HTTP contract, which this client speaks:

====================================================  =================================================
``GET  /status``                                       ``{health, version, capabilities}``
``POST /jobs`` (raw body, ``X-Filename`` header)       ``{job_id, status}``; the same file twice is two jobs
``GET  /jobs/<id>``                                    ``{job_id, status, ...}``; status is queued,
                                                       running, done, failed, cancelled or interrupted
``GET  /jobs/<id>/functions?query&offset&limit``       function list
``GET  /jobs/<id>/functions/<address>/decompile``      C-like pseudocode of one function
``GET  /jobs/<id>/strings?min_length&offset&limit``    printable strings
``GET  /jobs/<id>/attack-surface?band&category&min_score&limit``
                                                       functions ranked by a deterministic score
====================================================  =================================================

Rules this client enforces, whatever the sidecar says:

* The artifact is named by a path relative to the workspace. An absolute path, a ``..`` part, a symlink that
  leaves the workspace, a non-file and anything over :data:`MAX_ARTIFACT` are refused before a byte is read.
* A job id and a function address are checked against a strict pattern before they enter a URL.
* Every answer is clipped to :data:`MAX_RESPONSE` (96 KB) with an explicit truncation note, so a caller narrows
  the query instead of reading a clipped page twice.
* The attack-surface score is a prior for where to read first. Its answer carries a note saying it proves nothing.

An engagement that is stopped refuses ``analyze``. Reads are never gated by the network switches because they
reach the sidecar, not a target.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from redteam_ai_toolkit.storage import load_engagement

ENV_URL = "GHIDRA_SIDECAR_URL"
ENV_TOKEN = "GHIDRA_SIDECAR_TOKEN"
MAX_ARTIFACT = 256 * 1024 * 1024
MAX_RESPONSE = 96 * 1024
TIMEOUT = 60.0
JOB_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ADDRESS = re.compile(r"^(?:0x)?[0-9A-Fa-f]{1,16}$")
BANDS = ("critical", "high", "medium", "low")
STATUSES = ("queued", "running", "done", "failed", "cancelled", "interrupted")
TERMINAL = ("done", "failed", "cancelled", "interrupted")
SURFACE_NOTE = ("The attack-surface score is a review prior: it ranks where to read first and never proves a "
                "vulnerability. Confirm each candidate in the decompilation.")


class GhidraError(Exception):
    """A configuration, request or sidecar failure, worded for the caller."""


def base_url() -> str:
    url = os.environ.get(ENV_URL, "").strip().rstrip("/")
    if not url:
        raise GhidraError(f"The Ghidra sidecar is not configured. Set {ENV_URL} to its http:// address.")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.query or parts.fragment:
        raise GhidraError(f"{ENV_URL} must be a plain http:// or https:// address with no credentials or query.")
    return url


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    headers = {"Accept": "application/json", **(extra or {})}
    token = os.environ.get(ENV_TOKEN, "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def clip(value: Any) -> Any:
    """The JSON as is when it fits :data:`MAX_RESPONSE`, else a dict holding the clipped text and a truncation note."""
    text = json.dumps(value, indent=1, default=str)
    if len(text) <= MAX_RESPONSE:
        return value
    omitted = len(text) - MAX_RESPONSE
    return {"truncated": True, "omitted_bytes": omitted, "partial_json": text[:MAX_RESPONSE],
            "note": f"The answer was clipped at {MAX_RESPONSE // 1024} KB ({omitted} bytes omitted). "
                    "Narrow the query (a filter, a higher min_length, a smaller limit or a later offset) instead of re-reading it."}


def _open(request: urllib.request.Request) -> Any:
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # noqa: S310 - scheme checked in base_url
            raw = response.read(MAX_RESPONSE * 8 + 1)
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode("utf-8", "replace").strip()
        raise GhidraError(f"The Ghidra sidecar answered {exc.code}: {detail or exc.reason}") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise GhidraError(f"The Ghidra sidecar did not answer: {exc}") from exc
    if len(raw) > MAX_RESPONSE * 8:
        raise GhidraError("The Ghidra sidecar's answer was too large to read; narrow the query.")
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise GhidraError("The Ghidra sidecar did not answer with JSON.") from exc


def _get(path: str, query: dict[str, Any] | None = None) -> Any:
    pairs = {key: str(value) for key, value in (query or {}).items() if value not in (None, "")}
    url = base_url() + path + (("?" + urllib.parse.urlencode(pairs)) if pairs else "")
    return _open(urllib.request.Request(url, headers=_headers(), method="GET"))


def _job(job_id: str) -> str:
    if not isinstance(job_id, str) or not JOB_ID.match(job_id):
        raise GhidraError("A job id is letters, digits, dash or underscore, up to 64 characters.")
    return job_id


def _address(address: str) -> str:
    if not isinstance(address, str) or not ADDRESS.match(address.strip()):
        raise GhidraError("An address is hexadecimal, such as 0x401000.")
    text = address.strip()
    return text if text.lower().startswith("0x") else "0x" + text


def _bounded(name: str, value: int | None, low: int, high: int) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise GhidraError(f"{name} is a whole number from {low} to {high}.")
    return value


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
    if not path.is_file():
        raise GhidraError(f"No file at {relative} in the run directory.")
    size = path.stat().st_size
    if size == 0 or size > MAX_ARTIFACT:
        raise GhidraError(f"The artifact must be between 1 byte and {MAX_ARTIFACT // (1024 * 1024)} MiB (it is {size} bytes).")
    return path


def status() -> Any:
    """Health, version and capabilities. If this fails, report it and stop."""
    return clip(_get("/status"))


def analyze(workspace: Path, relative: str) -> Any:
    """Upload one artifact and return ``{job_id, status}``. The same file twice makes two jobs; keep the id."""
    if load_engagement(workspace).agent_controls.stopped:
        raise GhidraError("The engagement is stopped.")
    path = resolve_artifact(workspace, relative)
    size = path.stat().st_size
    with path.open("rb") as handle:
        request = urllib.request.Request(
            base_url() + "/jobs", data=handle, method="POST",
            headers=_headers({"Content-Type": "application/octet-stream", "Content-Length": str(size),
                              "X-Filename": urllib.parse.quote(path.name)}))
        answer = _open(request)
    if not isinstance(answer, dict) or not isinstance(answer.get("job_id"), str):
        raise GhidraError("The Ghidra sidecar accepted the upload but returned no job id.")
    return clip({"job_id": answer["job_id"], "status": answer.get("status", "queued"), "file": path.name, "bytes": size})


def job(job_id: str) -> Any:
    """Poll a job. Poll until ``done``; ``interrupted`` means the sidecar restarted and the file must be uploaded again."""
    answer = _get(f"/jobs/{_job(job_id)}")
    if isinstance(answer, dict) and answer.get("status") == "interrupted":
        answer["note"] = "The sidecar restarted during this job. Upload the artifact again for a new job."
    return clip(answer)


def functions(job_id: str, *, query: str = "", offset: int | None = None, limit: int | None = None) -> Any:
    return clip(_get(f"/jobs/{_job(job_id)}/functions",
                     {"query": query[:200], "offset": _bounded("offset", offset, 0, 10_000_000),
                      "limit": _bounded("limit", limit, 1, 1000)}))


def decompile(job_id: str, address: str) -> Any:
    return clip(_get(f"/jobs/{_job(job_id)}/functions/{_address(address)}/decompile"))


def strings(job_id: str, *, min_length: int | None = None, offset: int | None = None, limit: int | None = None) -> Any:
    return clip(_get(f"/jobs/{_job(job_id)}/strings",
                     {"min_length": _bounded("min_length", min_length, 1, 4096), "offset": _bounded("offset", offset, 0, 10_000_000),
                      "limit": _bounded("limit", limit, 1, 1000)}))


def attack_surface(job_id: str, *, band: str = "", category: str = "", min_score: int | None = None,
                   limit: int | None = None) -> Any:
    if band and band not in BANDS:
        raise GhidraError("band is critical, high, medium or low.")
    answer = _get(f"/jobs/{_job(job_id)}/attack-surface",
                  {"band": band, "category": category[:60], "min_score": _bounded("min_score", min_score, 0, 1000),
                   "limit": _bounded("limit", limit, 1, 500)})
    if isinstance(answer, dict):
        answer["note"] = SURFACE_NOTE
    return clip(answer)
