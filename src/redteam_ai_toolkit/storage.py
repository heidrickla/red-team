from __future__ import annotations

import json
import os
import threading
import time
import uuid
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
from typing import Any, Iterator

from redteam_ai_toolkit.admin import admin_authority_from_json
from redteam_ai_toolkit.ai import ai_settings_from_json
from redteam_ai_toolkit.artifacts import artifact_from_json
from redteam_ai_toolkit.approvals import approval_from_json
from redteam_ai_toolkit.exploration import ExplorationStatus, ExplorationThread
from redteam_ai_toolkit.execution_nodes import execution_node_from_json, execution_run_from_json
from redteam_ai_toolkit.inventory import attack_surface_from_json
from redteam_ai_toolkit.lab_safety import lab_safety_from_json
from redteam_ai_toolkit.guided_workflow import workflow_from_json
from redteam_ai_toolkit.models import (
    AgentControls,
    AutonomyMode,
    Engagement,
    EnvironmentProfile,
    Evidence,
    FindingStatus,
    OperatingMode,
    Finding,
    LogServerConfig,
    RulesOfEngagement,
    Severity,
)
from redteam_ai_toolkit.cases import CaseBlock, FindingCase
from redteam_ai_toolkit.retest import FindingRetest
from redteam_ai_toolkit.intercept import InterceptRule, JudgeConfig
from redteam_ai_toolkit.notifications import NotificationChannel
from redteam_ai_toolkit.test_cases import test_case_from_json


ENGAGEMENT_FILE = "engagement.json"
LOCK_FILE = ".engagement.lock"
_LOCK_POLL = 0.005
_locks: dict[str, WorkspaceLock] = {}
_locks_guard = threading.Lock()


class StaleEngagement(RuntimeError):
    """A save of an engagement copy that another writer's save has superseded since it was loaded."""


def _lock_file(handle: int, blocking: bool) -> bool:
    """Take the OS lock on the workspace lock file; False when it is held elsewhere and `blocking` is off."""
    if os.name == "nt":
        import msvcrt
        while True:
            try:
                msvcrt.locking(handle, msvcrt.LK_NBLCK, 1)
                return True
            except OSError:
                # LK_LOCK retries only once a second, so poll the non-blocking form instead.
                if not blocking:
                    return False
                time.sleep(_LOCK_POLL)
    import fcntl
    try:
        fcntl.flock(handle, fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _unlock_file(handle: int) -> None:
    if os.name == "nt":
        import msvcrt
        msvcrt.locking(handle, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(handle, fcntl.LOCK_UN)


class WorkspaceLock:
    """One workspace's writer lock: reentrant within a thread, exclusive across threads and processes.

    The thread lock orders this process's threads; its outermost holder also holds an OS lock on the
    workspace lock file, which the CLI and every console process take too.
    """

    def __init__(self, workspace: Path) -> None:
        self._workspace = workspace
        self._threads = threading.RLock()
        self._depth = 0
        self._handle: int | None = None

    def acquire(self, blocking: bool = True) -> bool:
        if not self._threads.acquire(blocking):
            return False
        if self._depth == 0:
            try:
                self._workspace.mkdir(parents=True, exist_ok=True)
                handle = os.open(self._workspace / LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
                if not _lock_file(handle, blocking):
                    os.close(handle)
                    self._threads.release()
                    return False
            except BaseException:
                self._threads.release()
                raise
            self._handle = handle
        self._depth += 1
        return True

    def release(self) -> None:
        self._depth -= 1
        if self._depth == 0 and self._handle is not None:
            handle, self._handle = self._handle, None
            try:
                _unlock_file(handle)
            finally:
                os.close(handle)
        self._threads.release()

    def __enter__(self) -> WorkspaceLock:
        self.acquire()
        return self

    def __exit__(self, *exc: object) -> None:
        self.release()


def workspace_lock(workspace: Path) -> WorkspaceLock:
    resolved = workspace.resolve()
    with _locks_guard:
        return _locks.setdefault(str(resolved).casefold(), WorkspaceLock(resolved))


def locked_workspace(function):
    @wraps(function)
    def wrapped(workspace: Path, *args, **kwargs):
        with workspace_lock(workspace):
            return function(workspace, *args, **kwargs)
    return wrapped


def atomic_json(path: Path, data: dict[str, Any]) -> None:
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(json.dumps(data, indent=2), encoding="utf-8")
        # Windows readers and antivirus can briefly deny replacement. Keep the
        # previous valid JSON visible while retrying; never truncate it in place.
        for attempt in range(20):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                if attempt == 19:
                    raise
                time.sleep(0.01)
    finally:
        temporary.unlink(missing_ok=True)


def engagement_path(workspace: Path) -> Path:
    return workspace / ENGAGEMENT_FILE


def _stored_revision(workspace: Path) -> int | None:
    path = engagement_path(workspace)
    if not path.exists():
        return None
    return int(json.loads(path.read_text(encoding="utf-8")).get("revision", 0))


@locked_workspace
def save_engagement(workspace: Path, engagement: Engagement) -> None:
    """Write the engagement, only if no other save has landed since this copy was loaded.

    The revision check runs under the cross-process lock, so a stale copy can never overwrite a newer one.
    """
    stored = _stored_revision(workspace)
    if stored != engagement.revision:
        raise StaleEngagement(
            "The engagement changed since this copy was loaded; nothing was saved. Load it again and retry."
            if engagement.revision is not None or stored is None else
            "An engagement already exists in this workspace; load it to change it."
        )
    revision = (stored or 0) + 1
    atomic_json(engagement_path(workspace), {**engagement.to_json(), "revision": revision})
    engagement.revision = revision


@locked_workspace
def load_engagement(workspace: Path) -> Engagement:
    raw = json.loads(engagement_path(workspace).read_text(encoding="utf-8"))
    engagement = engagement_from_json(raw)
    engagement.revision = int(raw.get("revision", 0))
    return engagement


@contextmanager
def engagement_transaction(workspace: Path) -> Iterator[Engagement]:
    """Load the engagement under the workspace lock and save it when the block exits without an exception."""
    with workspace_lock(workspace):
        engagement = load_engagement(workspace)
        yield engagement
        save_engagement(workspace, engagement)


def engagement_from_json(raw: dict[str, Any]) -> Engagement:
    roe_raw = raw.get("rules_of_engagement", {})
    controls_raw = raw.get("agent_controls", {})
    log_server_raw = raw.get("log_server", {})
    engagement = Engagement(
        name=raw["name"],
        operator=raw["operator"],
        guided_workflow=workflow_from_json(raw.get("guided_workflow")),
        admin_authority=admin_authority_from_json(
            raw.get("admin_authority", {}),
            default_admin=raw["operator"],
        ),
        ai_settings=ai_settings_from_json(raw.get("ai_settings", {})),
        rules_of_engagement=RulesOfEngagement(
            environment_profile=EnvironmentProfile(
                roe_raw.get("environment_profile", EnvironmentProfile.LAB.value)
            ),
            operating_mode=OperatingMode(roe_raw.get("operating_mode", OperatingMode.BLUE.value)),
            allowed_assets=list(roe_raw.get("allowed_assets", [])),
            allowed_techniques=list(roe_raw.get("allowed_techniques", [])),
            forbidden_actions=list(roe_raw.get("forbidden_actions", [])),
            notes=roe_raw.get("notes", ""),
        ),
        agent_controls=AgentControls(
            autonomy_mode=AutonomyMode(controls_raw.get("autonomy_mode", AutonomyMode.SUGGEST.value)),
            require_approval_for_commands=bool(
                controls_raw.get("require_approval_for_commands", True)
            ),
            allow_tool_execution=bool(controls_raw.get("allow_tool_execution", False)),
            allow_network_actions=bool(controls_raw.get("allow_network_actions", False)),
            frozen=bool(controls_raw.get("frozen", False)),
            stopped=bool(controls_raw.get("stopped", False)),
            max_actions_per_run=int(controls_raw.get("max_actions_per_run", 1)),
            allowlist=list(controls_raw.get("allowlist", [])),
            blocklist=list(
                controls_raw.get(
                    "blocklist",
                    [
                        "credential dumping",
                        "malware deployment",
                        "persistence",
                        "stealth or evasion",
                        "destructive changes",
                    ],
                )
            ),
            notes=controls_raw.get("notes", ""),
        ),
        log_server=LogServerConfig(
            enabled=bool(log_server_raw.get("enabled", False)),
            url=log_server_raw.get("url", ""),
            api_key_reference=log_server_raw.get("api_key_reference", ""),
            verify_tls=bool(log_server_raw.get("verify_tls", True)),
            event_types=list(log_server_raw.get("event_types", ["audit", "finding", "evidence"])),
        ),
        attack_surface=attack_surface_from_json(raw.get("attack_surface", {})),
        lab_safety=lab_safety_from_json(raw.get("lab_safety", {})),
        audit_log=list(raw.get("audit_log", [])),
    )
    engagement.execution_nodes = [
        execution_node_from_json(item)
        for item in raw.get("execution_nodes", [])
    ]
    engagement.execution_runs = [
        execution_run_from_json(item)
        for item in raw.get("execution_runs", [])
    ]
    engagement.evidence_artifacts = [
        artifact_from_json(item)
        for item in raw.get("evidence_artifacts", [])
    ]
    engagement.approval_requests = [
        approval_from_json(item)
        for item in raw.get("approval_requests", [])
    ]
    engagement.test_cases = [
        test_case_from_json(item)
        for item in raw.get("test_cases", [])
    ]
    engagement.exploration_threads = [
        ExplorationThread(
            id=item["id"],
            objective=item["objective"],
            hypothesis=item["hypothesis"],
            status=ExplorationStatus(item.get("status", ExplorationStatus.OPEN.value)),
            observations=list(item.get("observations", [])),
            next_questions=list(item.get("next_questions", [])),
            suggested_actions=list(item.get("suggested_actions", [])),
        )
        for item in raw.get("exploration_threads", [])
    ]
    engagement.evidence = [
        Evidence(
            id=item["id"],
            title=item["title"],
            source=item["source"],
            content=item["content"],
            created_at=item["created_at"],
            tags=list(item.get("tags", [])),
        )
        for item in raw.get("evidence", [])
    ]
    engagement.findings = [
        Finding(
            id=item["id"],
            title=item["title"],
            severity=Severity(item["severity"]),
            summary=item["summary"],
            impact=item["impact"],
            remediation=item["remediation"],
            evidence_ids=list(item.get("evidence_ids", [])),
            status=FindingStatus(item.get("status", FindingStatus.DRAFTED.value)),
            reproduction_steps=list(item.get("reproduction_steps", [])),
            retest_notes=item.get("retest_notes", ""),
            attack_technique_ids=list(item.get("attack_technique_ids", [])),
            owasp_category_ids=list(item.get("owasp_category_ids", [])),
            cis_control_ids=list(item.get("cis_control_ids", [])),
            vuln_class=str(item.get("vuln_class", "")),
            asset_ids=[str(entry) for entry in item.get("asset_ids", [])],
            poc_exchange_id=str(item.get("poc_exchange_id", "")),
            control_exchange_id=str(item.get("control_exchange_id", "")),
            poc_marker=str(item.get("poc_marker", "")),
        )
        for item in raw.get("findings", [])
    ]
    engagement.notification_channels = [
        NotificationChannel.from_json(item) for item in raw.get("notification_channels", [])
    ]
    engagement.finding_cases = [FindingCase.from_json(item) for item in raw.get("finding_cases", [])]
    engagement.case_blocks = [CaseBlock.from_json(item) for item in raw.get("case_blocks", [])]
    engagement.finding_retests = [FindingRetest.from_json(item) for item in raw.get("finding_retests", [])]
    engagement.intercept_rules = [InterceptRule.from_json(item) for item in raw.get("intercept_rules", [])]
    engagement.intercept_judge = JudgeConfig.from_json(dict(raw.get("intercept_judge") or {}))
    return engagement
