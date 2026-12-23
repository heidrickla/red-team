"""An optional MCP server on the console, so an external agent can read the engagement and prepare work.

It speaks the Model Context Protocol over Streamable HTTP (JSON-RPC 2.0 over POST ``/mcp``): initialize,
ping, tools/list and tools/call, with no batching and no server-initiated stream. This ports artex's
``/mcp`` server to the standard library.

It is off by default and has its own credentials. The console's per-launch session token never opens it,
and a bearer token here never opens the console. Tokens are stored as SHA-256 hashes in
``<workspace>/mcp/config.json``, shown once when minted, and carry a scope and an expiry.

* ``read`` tokens list and read: the summary, findings, runs, recorded traffic, OAST hits, the intercept
  rules, the autonomy budget and the audit tail.
* ``control`` tokens add the few actions that narrow or prepare work: prepare a tool run, send one
  Repeater request, compare two exchanges, mint an OAST token, and freeze the engagement.

A control token cannot do what only the admin does. It cannot approve or start a run, resume a frozen or
stopped engagement, stop the engagement, change scope, controls, rules or the mode, or manage tokens.
Every tool it can call goes through the same gates as the console's own routes, so scope, the allowlist and
blocklist, the execution and network switches and the deny rules apply. Every call is audited.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from redteam_ai_toolkit.audit import AuditEvent
from redteam_ai_toolkit.storage import atomic_json, engagement_transaction, load_engagement, workspace_lock

TOKEN_PREFIX = "rtmcp_"
SCOPES = ("read", "control")
MAX_BODY = 256 * 1024
MAX_RESULT = 30000
MAX_AUDIT_FIELD = 400
PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
INSTRUCTIONS = (
    "Red-team engagement console. Read tools describe the engagement; control tools prepare work for the "
    "admin to approve. Nothing here widens scope, approves a run or lifts a freeze."
)
RPC_PARSE, RPC_INVALID, RPC_NOT_FOUND, RPC_PARAMS = -32700, -32600, -32601, -32602


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


# -- configuration and tokens ---------------------------------------------------------------------

@dataclass
class McpToken:
    id: str
    name: str
    scope: str
    sha256: str
    created_at: str
    expires_at: str = ""
    revoked: bool = False
    last_used: str = ""

    def usable(self, now: datetime) -> bool:
        if self.revoked:
            return False
        return not self.expires_at or now < datetime.strptime(self.expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)

    def public(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "scope": self.scope, "created_at": self.created_at,
                "expires_at": self.expires_at, "revoked": self.revoked, "last_used": self.last_used}


@dataclass
class McpConfig:
    enabled: bool = False
    allowed_sources: list[str] = field(default_factory=list)
    tokens: list[McpToken] = field(default_factory=list)

    def public(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "allowed_sources": list(self.allowed_sources),
                "tokens": [item.public() for item in self.tokens]}


def _dir(workspace: Path) -> Path:
    return Path(workspace) / "mcp"


def load_config(workspace: Path) -> McpConfig:
    path = _dir(workspace) / "config.json"
    if not path.is_file():
        return McpConfig()
    raw = json.loads(path.read_text(encoding="utf-8"))
    return McpConfig(
        enabled=bool(raw.get("enabled", False)),
        allowed_sources=[str(item) for item in raw.get("allowed_sources", [])],
        tokens=[McpToken(**{k: v for k, v in item.items() if k in McpToken.__dataclass_fields__})
                for item in raw.get("tokens", [])],
    )


def save_config(workspace: Path, config: McpConfig) -> None:
    folder = _dir(workspace)
    folder.mkdir(parents=True, exist_ok=True)
    data = {"enabled": config.enabled, "allowed_sources": config.allowed_sources,
            "tokens": [token.__dict__ for token in config.tokens]}
    atomic_json(folder / "config.json", data)
    try:
        (folder / "config.json").chmod(0o600)
    except OSError:
        pass


def _hash(plaintext: str) -> str:
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def mutate_config(workspace: Path, change: Callable[[McpConfig], Any]) -> Any:
    with workspace_lock(workspace):
        config = load_config(workspace)
        result = change(config)
        save_config(workspace, config)
        return result


def set_enabled(workspace: Path, enabled: bool) -> McpConfig:
    return mutate_config(workspace, lambda config: (setattr(config, "enabled", enabled), config)[1])


def set_sources(workspace: Path, sources: list[str]) -> McpConfig:
    cleaned = []
    for item in sources:
        item = item.strip()
        if item:
            ip_network(item, strict=False)  # raises ValueError on a bad address or range
            cleaned.append(item)
    return mutate_config(workspace, lambda config: (setattr(config, "allowed_sources", cleaned), config)[1])


def create_token(workspace: Path, name: str, scope: str, days: int | None = 30) -> tuple[str, McpToken]:
    """Mint a token. The plaintext is returned once and never stored."""
    name = name.strip()
    if not name:
        raise ValueError("A token needs a name.")
    if scope not in SCOPES:
        raise ValueError("A token's scope is read or control.")
    if days is not None and not 1 <= days <= 365:
        raise ValueError("A token lasts 1 to 365 days.")
    plaintext = TOKEN_PREFIX + secrets.token_urlsafe(32)
    now = _now()
    token = McpToken(
        id=secrets.token_hex(4), name=name, scope=scope, sha256=_hash(plaintext), created_at=_iso(now),
        expires_at=_iso(now + timedelta(days=days)) if days else "",
    )

    def add(config: McpConfig) -> None:
        if any(item.name == name and not item.revoked for item in config.tokens):
            raise ValueError(f"A live token named {name} already exists.")
        config.tokens.append(token)

    mutate_config(workspace, add)
    return plaintext, token


def revoke_token(workspace: Path, token_id: str) -> None:
    def revoke(config: McpConfig) -> None:
        for item in config.tokens:
            if item.id == token_id:
                item.revoked = True
                return
        raise ValueError(f"No token with id {token_id}.")

    mutate_config(workspace, revoke)


def audit_tail(workspace: Path, limit: int = 50) -> list[dict[str, Any]]:
    path = _dir(workspace) / "audit.jsonl"
    if not path.is_file():
        return []
    with path.open(encoding="utf-8") as stream:
        lines = stream.readlines()[-max(1, min(limit, 500)):]
    out = []
    for line in lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def _audit(workspace: Path, entry: dict[str, Any]) -> None:
    folder = _dir(workspace)
    folder.mkdir(parents=True, exist_ok=True)
    with workspace_lock(workspace), (folder / "audit.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")


# -- tools -----------------------------------------------------------------------------------------

@dataclass
class Tool:
    name: str
    scope: str
    description: str
    schema: dict[str, Any]
    run: Callable[[Path, dict[str, Any]], Any]
    max_result: int = 0  # 0 means MAX_RESULT


def _obj(properties: dict[str, Any] | None = None, required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": properties or {}, "required": required or [], "additionalProperties": False}


_STR = {"type": "string"}
_INT = {"type": "integer"}


def _limit(args: dict[str, Any], default: int = 25) -> int:
    value = args.get("limit", default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("limit must be a whole number.")
    return max(1, min(value, 100))


def _text(args: dict[str, Any], key: str, required: bool = False) -> str:
    value = args.get(key, "")
    if not isinstance(value, str):
        raise ValueError(f"{key} must be text.")
    if required and not value.strip():
        raise ValueError(f"{key} is required.")
    return value


def _clip(value: Any, limit: int = 8000) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + "…[clipped]"
    return value


def _summary(workspace: Path, _args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.live_tools import LiveTools

    engagement = load_engagement(workspace)
    controls = engagement.agent_controls
    runs = LiveTools(workspace).list(limit=None)
    by_status: dict[str, int] = {}
    for job in runs:
        by_status[job["status"]] = by_status.get(job["status"], 0) + 1
    return {
        "name": engagement.name, "operator": engagement.operator,
        "environment": engagement.rules_of_engagement.environment_profile.value,
        "autonomy_mode": controls.autonomy_mode.value, "frozen": controls.frozen, "stopped": controls.stopped,
        "allow_tool_execution": controls.allow_tool_execution, "allow_network_actions": controls.allow_network_actions,
        "allowed_assets": list(engagement.rules_of_engagement.allowed_assets),
        "findings": len(engagement.findings), "evidence": len(engagement.evidence), "runs": by_status,
        "intercept_rules": len(engagement.intercept_rules),
    }


def _findings(workspace: Path, args: dict[str, Any]) -> Any:
    status, severity = _text(args, "status"), _text(args, "severity")
    out = []
    for item in load_engagement(workspace).findings:
        if status and item.status.value != status or severity and item.severity.value != severity:
            continue
        out.append({"id": item.id, "title": item.title, "severity": item.severity.value, "status": item.status.value})
    return out[:_limit(args, 50)]


def _finding(workspace: Path, args: dict[str, Any]) -> Any:
    wanted = _text(args, "id", True)
    for item in load_engagement(workspace).findings:
        if item.id == wanted:
            return {
                "id": item.id, "title": item.title, "severity": item.severity.value, "status": item.status.value,
                "summary": _clip(item.summary), "impact": _clip(item.impact), "remediation": _clip(item.remediation),
                "evidence_ids": item.evidence_ids, "reproduction_steps": [_clip(step, 1000) for step in item.reproduction_steps[:40]],
                "retest_notes": _clip(item.retest_notes),
            }
    raise ValueError(f"No finding {wanted}.")


def _cases(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit import cases

    engagement = load_engagement(workspace)

    def view(case: cases.FindingCase) -> dict[str, Any]:
        return {**case.to_json(), "evidence_review_current": cases.evidence_review_context(engagement, case)["current"]}

    wanted = _text(args, "id")
    if wanted:
        case = cases.get_case(engagement, wanted)
        return {**view(case), "report": _clip(case.report, 20000)}
    return {"counts": cases.distinct_defects(engagement),
            "cases": [{key: value for key, value in view(case).items() if key != "report"}
                      for case in engagement.finding_cases]}


def _candidates(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit import cases

    return cases.candidates(load_engagement(workspace), _text(args, "id", True))


def _retests(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit import retest

    engagement = load_engagement(workspace)
    finding_id = _text(args, "id", False)
    items = retest.for_finding(engagement, finding_id) if finding_id else engagement.finding_retests
    return {"retests": [item.to_json() for item in items[-50:]]}


def _g_int(args: dict[str, Any], key: str) -> int | None:
    value = args.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{key} must be a whole number.")
    return value


def _ghidra_status(workspace: Path, _args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit import ghidra

    return ghidra.status(workspace)


def _ghidra_analyze(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit import ghidra

    return ghidra.analyze(workspace, _text(args, "path", True))


def _ghidra_job(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit import ghidra

    return ghidra.job(workspace, _text(args, "job_id", True))


def _ghidra_functions(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit import ghidra

    return ghidra.functions(workspace, _text(args, "job_id", True), query=_text(args, "query"), offset=_g_int(args, "offset"),
                            limit=_g_int(args, "limit"))


def _ghidra_decompile(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit import ghidra

    return ghidra.decompile(workspace, _text(args, "job_id", True), _text(args, "address", True))


def _ghidra_strings(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit import ghidra

    return ghidra.strings(workspace, _text(args, "job_id", True), min_length=_g_int(args, "min_length"), offset=_g_int(args, "offset"),
                          limit=_g_int(args, "limit"))


def _ghidra_surface(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit import ghidra

    return ghidra.attack_surface(workspace, _text(args, "job_id", True), band=_text(args, "band"), category=_text(args, "category"),
                                 min_score=_g_int(args, "min_score"), limit=_g_int(args, "limit"))


def _runs(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.live_tools import LiveTools

    status = _text(args, "status")
    jobs = [job for job in LiveTools(workspace).list(limit=None) if not status or job["status"] == status]
    return [{"id": job["id"], "tool": job["tool"], "action": job["action"], "status": job["status"],
             "created_at": job["created_at"], "targets": job.get("targets", [])} for job in jobs[:_limit(args)]]


def _run(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.live_tools import LiveTools

    job = LiveTools(workspace).get(_text(args, "id", True))
    keep = ("id", "tool", "action", "options", "targets", "status", "created_at", "started_at", "finished_at",
            "requested_by", "approved_by", "error", "evidence_id", "artifact_id")
    out = {key: job.get(key) for key in keep}
    out["result"] = {key: _clip(value, 1000) for key, value in (job.get("result") or {}).items()}
    return out


def _traffic(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.web import traffic_list

    query = {key: [str(args.get(key, ""))] for key in ("host", "contains", "body") if args.get(key)}
    query["limit"] = [str(_limit(args, 25))]
    return traffic_list(workspace, query)


def _exchange(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.web import traffic_exchange

    found = traffic_exchange(workspace, _text(args, "id", True))
    if found is None:
        raise ValueError("No such exchange.")
    return {key: _clip(value) for key, value in found.items()}


def _oast_poll(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.web import oast_poll_token

    after = args.get("after", 0)
    if isinstance(after, bool) or not isinstance(after, int):
        raise ValueError("after must be a whole number.")
    return oast_poll_token(workspace, {"token": [_text(args, "token", True)], "after": [str(after)]})


def _autonomy(workspace: Path, _args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.autonomy import status

    return status(workspace)


def _rules(workspace: Path, _args: dict[str, Any]) -> Any:
    engagement = load_engagement(workspace)
    return {"rules": [item.to_json() for item in engagement.intercept_rules], "judge": engagement.intercept_judge.to_json()}


def _audit_log(workspace: Path, args: dict[str, Any]) -> Any:
    log = load_engagement(workspace).audit_log
    return log[-_limit(args, 25):]


def _prepare(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.live_tools import LiveTools

    options = args.get("options", {})
    if not isinstance(options, dict):
        raise ValueError("options must be an object.")
    job = LiveTools(workspace).prepare(
        _text(args, "tool", True), _text(args, "action") or "run", _text(args, "node_id"), **options)
    return {"id": job["id"], "status": job["status"], "tool": job["tool"], "action": job["action"],
            "note": "Prepared only. An admin approves it, or the autonomous mode does if its rules allow."}


def _repeater(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.web import repeater_send_request

    result = repeater_send_request(workspace, args)
    return {**result, "body": _clip(result.get("body", ""))}


def _diff(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.web import identity_diff

    return identity_diff(workspace, args)


def _oast_mint(workspace: Path, args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.web import oast_mint_token

    return oast_mint_token(workspace, args)


def _freeze(workspace: Path, _args: dict[str, Any]) -> Any:
    from redteam_ai_toolkit.web import set_freeze_state

    response = set_freeze_state(workspace, True)
    return {"summary": response.summary}


TOOLS: list[Tool] = [
    Tool("engagement_summary", "read", "Engagement name, mode, switches, scope assets and counts.", _obj(), _summary),
    Tool("list_findings", "read", "Findings, optionally by status or severity.",
         _obj({"status": _STR, "severity": _STR, "limit": _INT}), _findings),
    Tool("get_finding", "read", "One finding in full.", _obj({"id": _STR}, ["id"]), _finding),
    Tool("list_finding_cases", "read", "Finding cases (one per real defect) and the distinct-defect count, or one case with its report.",
         _obj({"id": _STR}), _cases),
    Tool("finding_candidates", "read", "Findings that may report the same defect as the one named. A hint, not a merge.",
         _obj({"id": _STR}, ["id"]), _candidates),
    Tool("list_finding_retests", "read", "Retests of findings (replay or manual), with verdict and evidence. Reading only; a retest is run by the admin.",
         _obj({"id": _STR}), _retests),
    Tool("ghidra_status", "read", "Ghidra health, version, JDK and capabilities. Call once first; if it fails, report it and stop.",
         _obj(), _ghidra_status, 96 * 1024),
    Tool("ghidra_analyze", "control", "Upload one binary (a path relative to the run directory) for Ghidra analysis; returns {job_id, status}. "
         "The same file twice makes two jobs, so keep the id and poll it with ghidra_job.",
         _obj({"path": _STR}, ["path"]), _ghidra_analyze, 96 * 1024),
    Tool("ghidra_job", "read", "State of a Ghidra job: running, done, failed, cancelled or interrupted (process gone: upload again). Poll until done.",
         _obj({"job_id": _STR}, ["job_id"]), _ghidra_job, 96 * 1024),
    Tool("ghidra_functions", "read", "List a job's functions, filtered by name or address text, paged with offset and limit.",
         _obj({"job_id": _STR, "query": _STR, "offset": _INT, "limit": _INT}, ["job_id"]), _ghidra_functions, 96 * 1024),
    Tool("ghidra_decompile", "read", "C-like pseudocode of one function by address, such as 0x401000.",
         _obj({"job_id": _STR, "address": _STR}, ["job_id", "address"]), _ghidra_decompile, 96 * 1024),
    Tool("ghidra_strings", "read", "Printable strings of a job. Raise min_length (about 8) instead of dumping everything.",
         _obj({"job_id": _STR, "min_length": _INT, "offset": _INT, "limit": _INT}, ["job_id"]), _ghidra_strings, 96 * 1024),
    Tool("ghidra_attack_surface", "read", "Functions ranked by a deterministic score (parsing, memory safety, command execution, crypto, "
         "indirect calls, JNI), filtered by band, category and min_score. A review prior, never a verdict.",
         _obj({"job_id": _STR, "band": _STR, "category": _STR, "min_score": _INT, "limit": _INT}, ["job_id"]),
         _ghidra_surface, 96 * 1024),
    Tool("list_runs", "read", "Tool runs, newest first, optionally by status.", _obj({"status": _STR, "limit": _INT}), _runs),
    Tool("get_run", "read", "One tool run's state and result summary.", _obj({"id": _STR}, ["id"]), _run),
    Tool("traffic_search", "read", "Recorded exchanges by host, URL text or body text.",
         _obj({"host": _STR, "contains": _STR, "body": _STR, "limit": _INT}), _traffic),
    Tool("traffic_get", "read", "One recorded exchange with its headers and bodies.", _obj({"id": _STR}, ["id"]), _exchange),
    Tool("oast_poll", "read", "Interactions recorded for an OAST token.",
         _obj({"token": _STR, "after": _INT}, ["token"]), _oast_poll),
    Tool("autonomy_status", "read", "The autonomous mode's budget and waiting runs.", _obj(), _autonomy),
    Tool("list_intercept_rules", "read", "The intercept rules and the judge settings.", _obj(), _rules),
    Tool("audit_tail", "read", "The latest audit events.", _obj({"limit": _INT}), _audit_log),
    Tool("prepare_run", "control", "Prepare a tool run for approval. Never approves or starts it.",
         _obj({"tool": _STR, "action": _STR, "node_id": _STR, "options": {"type": "object"}}, ["tool"]), _prepare),
    Tool("repeater_send", "control", "Send one scope-checked HTTP request and record the exchange.",
         _obj({"method": _STR, "url": _STR, "headers": {"type": "array", "items": _STR}, "body": _STR}, ["url"]), _repeater),
    Tool("diff_identity", "control", "Compare two recorded exchanges for broken object-level authorization.",
         _obj({"baseline": _STR, "comparison": _STR}, ["baseline", "comparison"]), _diff),
    Tool("oast_mint", "control", "Mint an out-of-band callback token.",
         _obj({"label": _STR, "ttl_minutes": _INT}, ["label"]), _oast_mint),
    Tool("freeze", "control", "Freeze the engagement so no run starts. Only the admin can resume it.", _obj(), _freeze),
]
_BY_NAME = {tool.name: tool for tool in TOOLS}


# -- protocol --------------------------------------------------------------------------------------

@dataclass
class Reply:
    status: int
    body: dict[str, Any] | None = None
    headers: dict[str, str] = field(default_factory=dict)


def _error(status: int, request_id: Any, code: int, message: str) -> Reply:
    return Reply(status, {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}})


def _plain(status: int, message: str, headers: dict[str, str] | None = None) -> Reply:
    return Reply(status, {"error": message}, headers or {})


def _source_allowed(config: McpConfig, remote: str) -> bool:
    if not config.allowed_sources:
        return True
    try:
        address = ip_address(remote)
    except ValueError:
        return False
    if getattr(address, "ipv4_mapped", None):
        address = address.ipv4_mapped
    return any(address in ip_network(item, strict=False) for item in config.allowed_sources)


def _origin_ok(origin: str, host: str) -> bool:
    if not origin:
        return True
    parsed = urlparse(origin)
    return bool(parsed.netloc) and parsed.netloc.casefold() == host.casefold()


def _authenticate(config: McpConfig, authorization: str) -> tuple[McpToken | None, str]:
    if not authorization[:7].casefold() == "bearer " or not authorization[7:].strip():
        return None, "missing access token: send Authorization: Bearer <token>"
    supplied = _hash(authorization[7:].strip())
    found = next((item for item in config.tokens if hmac.compare_digest(item.sha256, supplied)), None)
    if found is None:
        return None, "invalid access token"
    if not found.usable(_now()):
        return None, "access token revoked or expired"
    return found, ""


def handle(workspace: Path, *, method: str, headers: dict[str, str], body: bytes, remote: str) -> Reply:
    """Serve one request to /mcp. ``headers`` are lower-cased names."""
    config = load_config(workspace)
    if not config.enabled:
        return _plain(404, "not found")  # indistinguishable from an unknown path while off
    if not _source_allowed(config, remote):
        return _plain(403, f"source address {remote} is not allowed")
    if not _origin_ok(headers.get("origin", ""), headers.get("host", "")):
        return _plain(403, "origin not allowed")
    token, problem = _authenticate(config, headers.get("authorization", ""))
    if token is None:
        return _plain(401, problem, {"www-authenticate": 'Bearer realm="redteam-mcp"'})
    if method != "POST":
        return _plain(405, "method not allowed", {"allow": "POST"})
    if len(body) > MAX_BODY:
        return _error(413, None, RPC_INVALID, "request body too large")
    stripped = body.strip()
    if stripped.startswith(b"["):
        return _error(400, None, RPC_INVALID, "batch requests are not supported")
    try:
        request = json.loads(stripped)
    except ValueError:
        return _error(400, None, RPC_PARSE, "parse error")
    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
        return _error(400, None, RPC_INVALID, 'jsonrpc must be "2.0"')
    request_id, rpc_method = request.get("id"), request.get("method")
    if request_id is None or not rpc_method:
        return Reply(202)
    _touch(workspace, token)

    def ok(result: Any) -> Reply:
        return Reply(200, {"jsonrpc": "2.0", "id": request_id, "result": result})

    params = request.get("params") if isinstance(request.get("params"), dict) else {}
    if rpc_method == "initialize":
        asked = params.get("protocolVersion")
        version = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
        return ok({"protocolVersion": version, "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": "redteam-console", "title": "Red-team console"}, "instructions": INSTRUCTIONS})
    if rpc_method == "ping":
        return ok({})
    if rpc_method == "tools/list":
        return ok({"tools": [
            {"name": tool.name, "description": tool.description, "inputSchema": tool.schema,
             "annotations": {"readOnlyHint": tool.scope == "read", "destructiveHint": False}}
            for tool in TOOLS if _scope_allows(token.scope, tool.scope)]})
    if rpc_method == "tools/call":
        return _call(workspace, token, request_id, params, remote)
    return Reply(200, {"jsonrpc": "2.0", "id": request_id,
                       "error": {"code": RPC_NOT_FOUND, "message": f"method not found: {rpc_method}"}})


def _scope_allows(granted: str, needed: str) -> bool:
    return granted == "control" or needed == "read"


def _touch(workspace: Path, token: McpToken) -> None:
    def stamp(config: McpConfig) -> None:
        for item in config.tokens:
            if item.id == token.id:
                item.last_used = _iso(_now())

    mutate_config(workspace, stamp)


def _call(workspace: Path, token: McpToken, request_id: Any, params: dict[str, Any], remote: str) -> Reply:
    name = params.get("name")
    tool = _BY_NAME.get(name) if isinstance(name, str) else None
    if tool is None:
        return Reply(200, {"jsonrpc": "2.0", "id": request_id,
                           "error": {"code": RPC_PARAMS, "message": f"unknown tool: {name}"}})
    arguments = params.get("arguments")
    if arguments is None:
        arguments = {}
    failed, text = False, ""
    if not _scope_allows(token.scope, tool.scope):
        failed, text = True, f"the access token lacks the {tool.scope} scope and cannot call {tool.name}"
    elif not isinstance(arguments, dict):
        failed, text = True, "arguments must be a JSON object"
    else:
        unknown = set(arguments) - set(tool.schema["properties"])
        if unknown:
            failed, text = True, f"unknown argument(s): {', '.join(sorted(unknown))}"
        else:
            try:
                text = json.dumps(tool.run(workspace, arguments), indent=2, default=str)
            except Exception as exc:  # a tool failure is reported to the caller as an error result, not a transport error
                failed, text = True, f"{type(exc).__name__}: {exc}"
    cap = tool.max_result or MAX_RESULT
    text = text if len(text) <= cap else text[:cap] + "\n…[truncated]"
    entry = {"at": _iso(_now()), "token": token.name, "scope": token.scope, "tool": tool.name, "ok": not failed,
             "args": json.dumps(arguments, default=str)[:MAX_AUDIT_FIELD], "remote": remote}
    _audit(workspace, entry)
    if tool.scope == "control" and not failed:
        with engagement_transaction(workspace) as engagement:
            engagement.audit_log.append(AuditEvent.create(
                "mcp-control-call", engagement.operator, token=token.name, tool=tool.name, remote=remote).to_json())
    return Reply(200, {"jsonrpc": "2.0", "id": request_id,
                       "result": {"content": [{"type": "text", "text": text}], "isError": failed}})
