"""The managed-run lifecycle: prepare, explicit admin start, checkpoints, publication.

Adapters say what a tool takes, runs and produces; executors say where it runs.
Every run, on the console host or an execution node, crosses the same checks
here. Imports are local analysis, never instructions to execute.
"""
from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import re
import socket
import threading
import time
import uuid
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from typing import Any, Callable, Iterable

from redteam_ai_toolkit import adapters, intercept, scope
from redteam_ai_toolkit.adapters.base import (MAX_INPUT, FieldKind, Provenance, PublishContext, RunContext, StepRecord,
                                              normalize_field)
from redteam_ai_toolkit.admin import assert_admin
from redteam_ai_toolkit.artifacts import EvidenceArtifact, next_artifact_id, sha256_file
from redteam_ai_toolkit.audit import AuditEvent, utc_now
from redteam_ai_toolkit.execution_nodes import node_path_allowed
from redteam_ai_toolkit.executors import (DOCKER, MAX_OUTPUT, STREAMS, Executor, Handle, LocalExecutor, executor_for,
                                          stream_caps)
from redteam_ai_toolkit.inventory import AttackSurface, Endpoint, Service
from redteam_ai_toolkit.models import Evidence
from redteam_ai_toolkit.scope import Target
from redteam_ai_toolkit.storage import atomic_json, load_engagement, save_engagement, workspace_lock
from redteam_ai_toolkit.test_cases import TestCaseGenerator

EVIDENCE_LIMIT = 64 * 1024
ARTIFACT_TYPES = {".json": "json", ".jsonl": "jsonl", ".md": "markdown", ".xml": "xml", ".txt": "text"}
STOP_MARKER = "stop-requested"
# run.json carries live progress at most this often; the queue looks for a free slot this often.
LIVE_INTERVAL = 1.0
QUEUE_POLL = 0.25
ACTIVE = ("running", "paused")
# Settled by confinement on their own: the key an object is matched by, and its child lists.
SETTLED_APART = frozenset({"id", "services", "endpoints"})
_workers: dict[tuple[str, str], threading.Thread] = {}
_dispatchers: dict[str, threading.Thread] = {}
_workers_lock = threading.Lock()

__all__ = ["MAX_INPUT", "LiveTools", "ToolInterrupted", "tool_capability"]


class ToolInterrupted(Exception):
    pass


def tool_capability(name: str, nodes: Iterable[Any] = ()) -> dict[str, Any]:
    """What this build can do with a tool: implemented actions, its task group and readiness per host."""
    registry = adapters.registry()
    definition = next((tool for tool in adapters.catalog() if tool.name == name), None)
    declared = list(definition.actions) if definition else []
    actions = adapters.actions_for(name)
    run, imported = registry.get((name, "run")), registry.get((name, "import"))
    executable, local_ready = "", False
    if run is not None and run.processes is None:
        local_ready = True
    elif run is not None:
        local = LocalExecutor()
        found = [local.find(binary) for binary in (*run.binaries, *((DOCKER,) if run.images else ()))]
        local_ready, executable = bool(found) and all(found), next(iter(found), "")
    nodes = list(nodes)
    hosts = [_console_readiness(run, imported, local_ready), *(_node_readiness(name, run, node) for node in nodes)]
    node_ready = {host["id"]: host["ready"] for host in hosts[1:]}
    run_ready = run is not None and (local_ready or any(node_ready.values()))
    if run is not None and run.processes is None:
        status = "Native tool"
    elif run_ready:
        status = "Run and import ready" if imported else "Run ready"
    elif run is not None:
        status = f"{'Import ready; run' if imported else 'Run'} needs {_needs(run)} on the console host or a ready execution node"
    elif imported is not None:
        status = "Import ready"
    else:
        status = f"Declared ({', '.join(declared) or 'nothing'}); not available in this build"
    group = adapters.group(name) if definition else {"id": "", "label": ""}
    return {
        "actions": actions,
        "declared": declared,
        "ready": bool(actions),
        "run_ready": run_ready,
        "local_run_ready": local_ready,
        "nodes": node_ready,
        "hosts": hosts,
        "group": group["id"],
        "group_label": group["label"],
        "executable": executable,
        "status": status,
        "requires_asset": imported is not None and any(item.kind is FieldKind.ASSET and item.required for item in imported.fields),
        "fields": {action: [item.to_json() for item in registry[(name, action)].fields] for action in actions},
        "tasks": [{"action": action, "id": task.id, "label": task.label, "note": task.note}
                  for action in actions if (task := registry[(name, action)].task) is not None],
    }


def _needs(run) -> str:
    return ", ".join([binary.name for binary in run.binaries] + (["docker"] if run.images else []))


def _console_readiness(run, imported, local_ready: bool) -> dict[str, Any]:
    """state: ready (a run can start here), import (only an import), needs (a binary is missing)."""
    host = {"id": "console", "name": "Console host", "kind": "console", "hostname": socket.gethostname()}
    if run is not None and run.processes is None:
        return {**host, "ready": True, "state": "ready", "reason": "Built in; runs on the console host."}
    if run is not None and local_ready:
        return {**host, "ready": True, "state": "ready", "reason": "Installed on the console host."}
    if run is not None:
        tail = "; saved output can still be imported here." if imported else "."
        return {**host, "ready": False, "state": "needs", "reason": f"Needs {_needs(run)} on the console host{tail}"}
    if imported is not None:
        return {**host, "ready": True, "state": "import", "reason": "Imports saved output on the console host."}
    return {**host, "ready": False, "state": "unavailable", "reason": "Not available in this build."}


def _node_readiness(name: str, run, node) -> dict[str, Any]:
    """Whether a run of `name` can go to this node, and why not when it cannot."""
    host = {"id": node.id, "name": node.name, "kind": "node", "hostname": node.address}
    status = getattr(node.status, "value", node.status)
    if run is None:
        return {**host, "ready": False, "state": "console-only", "reason": "Imports run on the console host only."}
    if not run.remote:
        return {**host, "ready": False, "state": "console-only", "reason": "Runs on the console host only."}
    if status != "ready":
        return {**host, "ready": False, "state": "not-ready",
                "reason": f"Node {node.name} is {status}; run its health check."}
    if name not in node.available_tools:
        return {**host, "ready": False, "state": "needs",
                "reason": f"Needs {_needs(run)} on {node.name}; its last health check did not verify {name}."}
    return {**host, "ready": True, "state": "ready", "reason": f"Verified on {node.name}: {node.available_tools[name]}"}


class _Counting:
    """The run's executor, keeping the handle it spawns so the stream sizes its readers counted are read at step end."""

    def __init__(self, executor: Executor) -> None:
        self._executor = executor
        self._handle: Handle | None = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._executor, name)

    def spawn(self, step: dict[str, Any], run_dir: Path) -> Handle:
        self._handle = self._executor.spawn(step, run_dir)
        return self._handle

    def streams(self, run_dir: Path) -> dict[str, int]:
        """Each stream's length as its reader counted it; a stream file of any other length was written by something else."""
        assert self._handle is not None
        sizes = self._handle.sizes()
        counted = {name: sizes[name] for name in STREAMS}
        for name, size in counted.items():
            path = run_dir / name
            if (path.stat().st_size if path.is_file() else 0) != size:
                raise ValueError(f"{name} was written by something other than the step's output stream; "
                                 "the run stopped.")
        return counted


def _aligned(current: list[Any], earlier: list[Any], ok: Callable[[Any, Any], bool]) -> tuple[list[Any], int]:
    """Items kept by position: an unchanged one stays, a changed one that fails is restored, a new one that fails goes.

    `ok(item, old)` gets the item at the same position before, or None.
    """
    kept, dropped = [], 0
    for index, item in enumerate(current):
        old = earlier[index] if index < len(earlier) else None
        if item == old or ok(item, old):
            kept.append(item)
            continue
        dropped += 1
        if old is not None:
            kept.append(old)
    return kept, dropped


def _renumber(items: list[Any], earlier: set[str], prefix: str) -> None:
    """New IDs follow position, so a dropped object leaves no gap the next len()+1 ID would collide with."""
    used = {item.id for item in items if item.id in earlier}
    for position, item in enumerate(items, start=1):
        if item.id in earlier:
            continue
        index = position
        while f"{prefix}-{index:04d}" in used:
            index += 1
        item.id = f"{prefix}-{index:04d}"
        used.add(item.id)


def import_outcome(job: dict) -> dict[str, Any]:
    """What an import run published and what it kept out, for the CLI and chat to report."""
    result = job.get("result") or {}
    outcome = {"run_id": job["id"], "tool": job["tool"], "status": job["status"],
               "import_summary": result.get("import_summary", {}),
               "dropped_outside_targets": result.get("dropped_outside_targets", 0),
               "redacted_outside_targets": result.get("redacted_outside_targets", 0)}
    return {**outcome, "error": job["error"]} if job.get("error") else outcome


def _read_json(path: Path) -> dict:
    # On Windows a reader can be refused for a moment while the worker replaces run.json; retry briefly.
    for attempt in range(40):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except PermissionError:
            if attempt == 39:
                raise
            time.sleep(0.01)
    raise AssertionError("unreachable")


class LiveTools:
    def __init__(self, workspace: Path, slots: int = 1):
        self.workspace = workspace.resolve()
        self.slots = slots  # how many runs `start` lets be live at once in this workspace
        self.directory = self.workspace / "tool-runs"

    def _path(self, job_id: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", job_id):
            raise ValueError("Invalid tool run ID.")
        return self.directory / job_id / "run.json"

    def get(self, job_id: str) -> dict:
        path = self._path(job_id)
        if not path.is_file():
            raise ValueError("Tool run not found.")
        return _read_json(path)

    def list(self, limit: int | None = 50) -> list[dict]:
        if not self.directory.exists():
            return []
        paths = sorted(self.directory.glob("*/run.json"), key=lambda item: item.stat().st_mtime, reverse=True)
        return [_read_json(path) for path in (paths if limit is None else paths[:limit])]

    def _save(self, job: dict) -> None:
        atomic_json(self._path(job["id"]), job)

    @staticmethod
    def _node(engagement, node_id: str):
        """The execution node a run uses, or None for the console host."""
        if not node_id:
            return None
        node = next((item for item in engagement.execution_nodes if item.id == node_id), None)
        if node is None:
            raise ValueError("Select a registered execution node.")
        if getattr(node.status, "value", node.status) != "ready":
            raise ValueError(f"Execution node {node_id} is not ready; run its health check first.")
        return node

    def _validate(self, engagement, job: dict) -> None:
        """Every gate a run must pass, re-run at prepare, start and every checkpoint."""
        adapter = adapters.adapter(job["tool"], job["action"])
        definition = next(tool for tool in adapters.catalog() if tool.name == job["tool"])
        controls = engagement.agent_controls
        if controls.stopped:
            raise ToolInterrupted("Engagement stopped.")
        if not controls.allow_tool_execution:
            raise PermissionError("Enable tool execution in Autonomy controls first.")
        terms = {job["tool"].casefold(), job["action"].casefold(), definition.category.value}
        if controls.allowlist and not terms.intersection(item.casefold() for item in controls.allowlist):
            raise PermissionError(f"{job['tool']} is not in the agent allowlist.")
        denied = engagement.active_denials()
        if terms.intersection(denied):
            raise PermissionError(f"{job['tool']} / {job['action']} is blocklisted.")
        if adapter.network and not controls.allow_network_actions:
            raise PermissionError("Enable network actions in Autonomy controls first.")
        node = self._node(engagement, job.get("node_id", ""))
        for item in adapter.fields:
            value = job["options"].get(item.name)
            if item.kind is FieldKind.NODE_PATH and value and node is not None and not node_path_allowed(node, value, item.root):
                where = f"{node.data_root}/{item.root}" if item.root else node.data_root
                raise ValueError(f"{item.label} must be under the node's data directory {where}.")
        for target in job["targets"]:
            scope.check(Target.from_json(target), engagement.rules_of_engagement.allowed_assets, controls.blocklist)
        # A deny rule holds in every autonomy mode. Allow and ask are read by the autonomous loop, which
        # sits on top of this gate and never replaces it.
        ruled = intercept.evaluate(
            engagement.intercept_rules, job["tool"], job["action"], job["options"], job.get("argv", []))
        if ruled.action == "deny":
            raise PermissionError(ruled.message)
        for item in adapter.fields:
            value = job["options"].get(item.name)
            if item.kind is FieldKind.ASSET and value and not any(asset.id == value for asset in engagement.attack_surface.assets):
                raise ValueError("Select an existing inventory asset.")

    def prepare(self, tool: str, action: str = "run", node_id: str = "", **options) -> dict:
        adapter = adapters.adapter(tool, action)
        supplied = {key: value for key, value in options.items() if value not in (None, "")}
        if set(supplied) - {item.name for item in adapter.fields}:
            raise ValueError("Unknown tool options.")
        with workspace_lock(self.workspace):
            engagement = load_engagement(self.workspace)
            node = self._node(engagement, node_id)
            if node is not None and not adapter.remote:
                raise ValueError(f"{tool} {action} runs only on the console host.")
            executor = executor_for(node)
            values: dict[str, Any] = {}
            targets: list[Target] = []
            for item in adapter.fields:
                raw = supplied.get(item.name, item.default)
                if raw in (None, ""):
                    if item.required:
                        raise ValueError(f"{item.label} is required.")
                    continue
                values[item.name], found = normalize_field(item, raw, engagement, self)
                targets.extend(found)
            job = {
                "id": uuid.uuid4().hex, "tool": tool, "action": action, "options": values,
                "node_id": node_id, "host": executor.host, "targets": [target.to_json() for target in targets],
                "inputs": {}, "steps": [], "argv": [], "outputs": {}, "files": [],
                "status": "pending", "created_at": utc_now(), "started_at": "", "finished_at": "",
                "requested_by": engagement.operator, "approved_by": "", "result": {}, "error": "",
                "artifact_id": "", "evidence_id": "",
            }
            self._validate(engagement, job)
            if engagement.agent_controls.frozen:
                raise PermissionError("Resume the engagement before preparing a tool run.")
            directory = self._path(job["id"]).parent
            if adapter.processes is not None:
                # The resolved commands are fixed now and shown for review; start runs exactly these.
                job["steps"] = [executor.plan(spec, directory, job["id"]) for spec in adapter.processes(job)]
                job["argv"] = [step["argv"] for step in job["steps"]]
            directory.mkdir(parents=True)
            for item in adapter.fields:
                if item.name in values and item.kind in {FieldKind.LOCAL_FILE, FieldKind.RUN_REF}:
                    job["inputs"][item.snapshot] = self._snapshot(item, values[item.name], directory)
                    values[f"{item.name}_sha256"] = job["inputs"][item.snapshot]
            self._save(job)
            self._audit(engagement, "tool-prepared", job)
            save_engagement(self.workspace, engagement)
            return job

    def _snapshot(self, item, value: str, directory: Path) -> str:
        """Copy exactly the bytes the operator approves; later source edits cannot change the input."""
        if item.kind is FieldKind.RUN_REF:
            referenced = self.get(value)
            source = self._path(value).parent / item.ref_output
            expected = referenced["outputs"][item.ref_output]["sha256"]
        else:
            source, expected = Path(value), ""
        with source.open("rb") as handle:
            data = handle.read(MAX_INPUT + 1)
        digest = hashlib.sha256(data).hexdigest()
        if len(data) > MAX_INPUT or (expected and digest != expected):
            raise ValueError("Input changed or exceeds 8 MiB. Prepare it again.")
        (directory / item.snapshot).write_bytes(data)
        return digest

    def start(self, job_id: str, *, background: bool = True) -> dict:
        with workspace_lock(self.workspace):
            engagement = load_engagement(self.workspace)
            job = self.get(job_id)
            if job["status"] != "pending":
                raise ValueError("Only a pending tool run can be started; runs cannot be replayed.")
            if "targets" not in job:
                raise ValueError("This run was prepared by an earlier version; prepare it again.")
            assert_admin(engagement.admin_authority, engagement.operator, "tool execution")
            self._validate(engagement, job)
            if engagement.agent_controls.frozen:
                raise PermissionError("Resume the engagement before starting a tool run.")
            runs = self.list(limit=None)
            if sum(item["status"] in ACTIVE for item in runs) >= self.slots:
                raise ValueError("A tool is already running. Wait for it or use Stop.")
            if any(item["status"] == "approved" for item in runs):
                raise ValueError("Approved runs are queued for the slot; approve this run to queue it behind them.")
            job["approved_by"] = engagement.operator
            self._launch(engagement, job, background=background)
        if not background:
            self._execute(job)
            return self.get(job_id)
        return job

    def import_file(self, tool: str, path: str, **options: Any) -> dict:
        """Import a saved export as a managed run on the console host; it publishes before this returns.

        The run is prepared and started as the admin, so its inventory is confined like any other run's.
        """
        job = self.prepare(tool, "import", path=path, **options)
        return self.start(job["id"], background=False)

    def _launch(self, engagement, job: dict, *, background: bool = True) -> None:
        """Mark an admitted run running and hand it to a worker; the caller holds the workspace lock."""
        job.update(status="running", started_at=utc_now())
        self._save(job)
        self._audit(engagement, "tool-started", job)
        save_engagement(self.workspace, engagement)
        if background:
            worker = threading.Thread(target=self._execute, args=(job,), daemon=True)
            with _workers_lock:
                _workers[(str(self.workspace), job["id"])] = worker
            worker.start()

    def approve(self, job_ids: Iterable[str]) -> list[dict]:
        """Admin approval of one or more prepared runs: the first starts when the slot is free, the rest queue in order."""
        ids = list(dict.fromkeys(str(item).strip() for item in job_ids))
        if not ids:
            raise ValueError("Give at least one prepared run to approve.")
        with workspace_lock(self.workspace):
            engagement = load_engagement(self.workspace)
            assert_admin(engagement.admin_authority, engagement.operator, "tool execution")
            if engagement.agent_controls.frozen:
                raise PermissionError("Resume the engagement before approving a tool run.")
            jobs = [self.get(job_id) for job_id in ids]
            # A batch is approved whole or not at all.
            for job in jobs:
                if job["status"] != "pending":
                    raise ValueError(f"Run {job['id']} is {job['status']}; only a prepared run can be approved.")
                if "targets" not in job:
                    raise ValueError("This run was prepared by an earlier version; prepare it again.")
                self._validate(engagement, job)
            position = max((int(item.get("queue", 0)) for item in self.list(limit=None)), default=0)
            for job in jobs:
                position += 1
                job.update(status="approved", approved_by=engagement.operator, approved_at=utc_now(), queue=position)
                self._save(job)
                self._audit(engagement, "tool-approved", job)
            save_engagement(self.workspace, engagement)
            if self._start_next():
                self._ensure_dispatcher()
            return [self.get(job["id"]) for job in jobs]

    def queued(self) -> list[dict]:
        """Approved runs waiting for the slot, in start order."""
        return sorted((job for job in self.list(limit=None) if job["status"] == "approved"),
                      key=lambda job: int(job.get("queue", 0)))

    def _start_next(self) -> bool:
        """Start the oldest queued run if the slot is free and nothing holds it; True while runs stay queued."""
        with workspace_lock(self.workspace):
            runs = self.list(limit=None)
            queued = sorted((job for job in runs if job["status"] == "approved"), key=lambda job: int(job.get("queue", 0)))
            if not queued:
                return False
            engagement = load_engagement(self.workspace)
            if engagement.agent_controls.stopped:
                self.cancel_queue("Engagement stopped before start.")
                return False
            if engagement.agent_controls.frozen or any(job["status"] in ACTIVE for job in runs):
                return True
            job = queued[0]
            try:
                # Re-validated now: scope, controls or the admin may have changed since approval.
                assert_admin(engagement.admin_authority, job["approved_by"], "tool execution")
                self._validate(engagement, job)
            except Exception as exc:
                job.update(status="failed", error=f"Not started: {exc}", finished_at=utc_now())
                self._save(job)
                self._audit(engagement, "tool-failed", job)
                save_engagement(self.workspace, engagement)
                return len(queued) > 1
            self._launch(engagement, job)
            return len(queued) > 1

    def cancel_queue(self, reason: str) -> list[dict]:
        """Cancel every queued run, as Stop does; nothing queued starts afterwards."""
        with workspace_lock(self.workspace):
            cancelled = self.queued()
            if not cancelled:
                return []
            engagement = load_engagement(self.workspace)
            for job in cancelled:
                job.update(status="cancelled", error=reason, finished_at=utc_now())
                self._save(job)
                self._audit(engagement, "tool-cancelled", job)
            save_engagement(self.workspace, engagement)
            return cancelled

    def _ensure_dispatcher(self) -> None:
        """One queue thread per workspace while runs are queued; the caller holds the workspace lock."""
        key = str(self.workspace)
        with _workers_lock:
            current = _dispatchers.get(key)
            if current is not None and current.is_alive():
                return
            thread = threading.Thread(target=self._dispatch, daemon=True, name="redteam-run-queue")
            _dispatchers[key] = thread
        thread.start()

    def _dispatch(self) -> None:
        key = str(self.workspace)
        try:
            while True:
                # Deciding to exit and deregistering happen under the workspace lock, so an approval never strands a run.
                with workspace_lock(self.workspace):
                    if not self._start_next():
                        with _workers_lock:
                            _dispatchers.pop(key, None)
                        return
                time.sleep(QUEUE_POLL)
        finally:
            with _workers_lock:
                if _dispatchers.get(key) is threading.current_thread():
                    _dispatchers.pop(key, None)

    def recover_interrupted(self) -> None:
        """A new console process never silently replays an interrupted action, and stops what it left on a node."""
        with workspace_lock(self.workspace):
            engagement = None
            for job in self.list(limit=None):
                with _workers_lock:
                    worker = _workers.get((str(self.workspace), job["id"]))
                if job["status"] == "approved" and not self._dispatcher_alive():
                    job.update(status="interrupted", finished_at=utc_now(),
                               error="Console exited while this run was queued; it never started. Prepare it again.")
                    self._save(job)
                    continue
                if job["status"] in ACTIVE and not (worker and worker.is_alive()):
                    error = "Console exited before completion; review evidence and prepare a new run."
                    if job.get("steps"):
                        node = None
                        try:
                            if job.get("node_id"):
                                engagement = engagement or load_engagement(self.workspace)
                                node = next((item for item in engagement.execution_nodes if item.id == job["node_id"]),
                                            None)
                                if node is None:
                                    raise ValueError(f"node {job['node_id']} is no longer registered")
                            executor_for(node).stop(job["id"], job["steps"])
                        except Exception as exc:  # recovery must finish; the operator sees what was left
                            where = f"node {job['node_id']}" if job.get("node_id") else "the console host"
                            error += f" Its processes on {where} could not be stopped: {exc}"
                    job.update(status="interrupted", error=error, finished_at=utc_now())
                    self._save(job)

    def _dispatcher_alive(self) -> bool:
        with _workers_lock:
            thread = _dispatchers.get(str(self.workspace))
        return thread is not None and thread.is_alive()

    def stop(self, job_id: str, *, pending: bool = True) -> dict:
        """Cancel a pending or queued run, or mark a running one so its worker kills it at the next checkpoint.

        The engagement stays active: this stops one run, not the engagement. `pending=False` refuses a
        prepared run, which is discarded instead.
        """
        with workspace_lock(self.workspace):
            engagement = load_engagement(self.workspace)
            job = self.get(job_id)
            if engagement.admin_authority.require_admin_for_freeze_resume_stop:
                assert_admin(engagement.admin_authority, engagement.operator, "stop")
            if job["status"] == "pending" and not pending:
                raise ValueError(f"Run {job_id} is awaiting approval; discard it instead.")
            if job["status"] in {"pending", "approved"}:
                job.update(status="cancelled", error="Stopped before start.", finished_at=utc_now())
                self._save(job)
                self._audit(engagement, "tool-cancelled", job)
            elif job["status"] in ACTIVE:
                # A file, not a run.json edit: the worker owns run.json and may be in another console process.
                (self._path(job_id).parent / STOP_MARKER).touch()
                self._audit(engagement, "tool-stop-requested", job)
                job = {**job, "stop_requested": True}
            else:
                raise ValueError(f"Run {job_id} is already {job['status']}.")
            save_engagement(self.workspace, engagement)
            return job

    def discard(self, job_id: str) -> dict:
        """Drop a prepared run the admin will not approve; a queued or running run is stopped instead."""
        with workspace_lock(self.workspace):
            engagement = load_engagement(self.workspace)
            job = self.get(job_id)
            if engagement.admin_authority.require_admin_for_approvals:
                assert_admin(engagement.admin_authority, engagement.operator, "discarding a prepared run")
            if job["status"] != "pending":
                raise ValueError(f"Run {job_id} is {job['status']}; only a prepared run awaiting approval can be discarded.")
            job.update(status="discarded", error="Discarded before approval.", finished_at=utc_now())
            self._save(job)
            self._audit(engagement, "tool-discarded", job)
            save_engagement(self.workspace, engagement)
            return job

    def _audit(self, engagement, action: str, job: dict) -> None:
        engagement.audit_log.append(AuditEvent.create(
            action, engagement.operator, job_id=job["id"], tool=job["tool"],
            tool_action=job["action"], status=job["status"], host=job.get("host", "console"),
        ).to_json())

    def _checkpoint(self, job: dict, *, wait_for_resume: bool = True) -> None:
        while True:
            if (self._path(job["id"]).parent / STOP_MARKER).exists():
                raise ToolInterrupted("Stopped by the operator.")
            engagement = load_engagement(self.workspace)
            self._validate(engagement, job)
            assert_admin(engagement.admin_authority, job["approved_by"], "continued tool execution")
            if not engagement.agent_controls.frozen or not wait_for_resume:
                if job["status"] == "paused":
                    job["status"] = "running"
                    self._save(job)
                return
            if job["status"] != "paused":
                job["status"] = "paused"
                self._save(job)
            time.sleep(0.1)

    @contextmanager
    def _publication_lock(self, job: dict):
        lock = workspace_lock(self.workspace)
        while True:
            self._checkpoint(job)
            lock.acquire()
            if not load_engagement(self.workspace).agent_controls.frozen:
                break
            lock.release()
        try:
            yield
        finally:
            lock.release()

    def _progress(self, job: dict, result: dict) -> None:
        job["result"] = result
        self._save(job)

    def _execute(self, job: dict) -> None:
        directory = self._path(job["id"]).parent
        executor: Executor | None = None
        try:
            adapter = adapters.adapter(job["tool"], job["action"])
            self._checkpoint(job)
            for name, digest in job["inputs"].items():
                if sha256_file(directory / name) != digest:
                    raise ValueError("Prepared input integrity check failed.")
            result: dict[str, Any] = {}
            observed: list[StepRecord] = []
            if adapter.native is not None:
                result = adapter.native(RunContext(job, directory, partial(self._checkpoint, job), partial(self._progress, job)))
            if job["steps"]:
                executor = executor_for(self._node(load_engagement(self.workspace), job["node_id"]))
                # Checks are code, not run.json data: take them from the adapter's specs for this same job.
                specs = adapter.processes(job) if adapter.processes is not None else ()
                if len(specs) != len(job["steps"]):
                    raise ValueError("The adapter's steps changed since this run was prepared; prepare it again.")
                executor.stage(job["id"], directory, list(job["inputs"]))
                result["steps"] = []
                for index, (spec, step) in enumerate(zip(specs, job["steps"], strict=True)):
                    if index:
                        self._checkpoint(job)
                    counting = _Counting(executor)
                    result["steps"].append(self._run_step(job, counting, step, directory, index))
                    streams = counting.streams(directory)
                    # What the check returns stays in this process until publication; no file carries it.
                    observed.append(StepRecord(spec.check(directory) if spec.check is not None else None, streams))
            if adapter.scrub is not None:
                adapter.scrub(directory)
            self._checkpoint(job)
            # Reload after I/O so Stop, UI edits and previous findings survive publication.
            with self._publication_lock(job):
                engagement = load_engagement(self.workspace)
                self._validate(engagement, job)
                targets = [Target.from_json(item) for item in job["targets"]]
                produced = [output["name"] for step in job["steps"] for output in step["outputs"]
                            if (directory / output["name"]).is_file()]
                bounds = self._publication_targets(engagement, job, targets)
                context = PublishContext(engagement, job, directory, result, targets, files=produced, scope_targets=bounds,
                                         steps=observed)
                before = copy.deepcopy(engagement.attack_surface)
                if adapter.parse is not None:
                    result.update(adapter.parse(context))
                dropped, redacted = self._confine(engagement, before, bounds, context.provenance)
                dropped += context.refused
                if dropped:
                    result["dropped_outside_targets"] = dropped
                if redacted:
                    result["redacted_outside_targets"] = redacted
                if adapter.followups:
                    result["followup_tests_added"] = self._followups(engagement)
                atomic_json(directory / "result.json", result)
                files = ["result.json", *context.files]
                evidence_id = engagement.next_evidence_id()
                content = json.dumps(result, ensure_ascii=False)
                if len(content) > EVIDENCE_LIMIT:
                    content = json.dumps({"summary_truncated": True, "result_sha256": sha256_file(directory / "result.json"),
                                          "keys": sorted(result)})
                engagement.evidence.append(Evidence(
                    id=evidence_id, title=f"{job['tool']} {job['action']} result", source=f"tool-run:{job['id']}",
                    content=content, created_at=utc_now(), tags=[job["tool"], "tool-result"],
                ))
                artifact_ids, outputs = [], {}
                for name in files:
                    path = directory / name
                    outputs[name] = {"sha256": sha256_file(path), "bytes": path.stat().st_size}
                    artifact = EvidenceArtifact(
                        id=next_artifact_id(len(engagement.evidence_artifacts)), title=f"{job['tool']} {name}",
                        artifact_type=ARTIFACT_TYPES.get(path.suffix, "file"), path=str(path),
                        sha256=outputs[name]["sha256"], source=f"tool-run:{job['id']}", linked_evidence_ids=[evidence_id],
                    )
                    engagement.evidence_artifacts.append(artifact)
                    artifact_ids.append(artifact.id)
                job.pop("live", None)
                job.update(status="completed", result=result, artifact_id=artifact_ids[0], evidence_id=evidence_id,
                           files=files, outputs=outputs, finished_at=utc_now())
                self._audit(engagement, "tool-completed", job)
                save_engagement(self.workspace, engagement)
                self._save(job)
        except Exception as exc:
            job.pop("live", None)
            job.update(status="cancelled" if isinstance(exc, ToolInterrupted) else "failed", error=str(exc), finished_at=utc_now())
            self._save(job)
            with workspace_lock(self.workspace):
                engagement = load_engagement(self.workspace)
                self._audit(engagement, f"tool-{job['status']}", job)
                save_engagement(self.workspace, engagement)
        finally:
            if executor is not None:
                self._cleanup(job, executor)
            with _workers_lock:
                _workers.pop((str(self.workspace), job["id"]), None)

    def _cleanup(self, job: dict, executor: Executor) -> None:
        """End what is left of the run on its host and remove its working directory once outputs are local.

        A failure is noted, never raised. A node keeps the directory while any of the run's processes might remain.
        """
        try:
            executor.cleanup(job["id"])
        except Exception as exc:  # the run's outcome stands; the operator sees what was left behind
            job["cleanup_error"] = f"The run directory on {executor.host} was not removed: {exc}"
            self._save(job)

    def _run_step(self, job: dict, executor: Executor, step: dict, directory: Path, index: int = 0) -> dict[str, Any]:
        caps = stream_caps(step)
        handle = executor.spawn(step, directory)
        started = time.monotonic()
        reported: float | None = None
        try:
            while (code := handle.poll()) is None:
                # Freeze lets the current process finish and pauses before the next step; Stop kills it now.
                self._checkpoint(job, wait_for_resume=False)
                elapsed = time.monotonic() - started
                if elapsed > step["timeout"]:
                    raise TimeoutError(f"{job['tool']} exceeded its {step['timeout']}-second runtime limit.")
                sizes = handle.sizes()
                self._check_caps(sizes, caps)
                if reported is None or elapsed - reported >= LIVE_INTERVAL:
                    reported = elapsed
                    job["live"] = {"step": index, "elapsed": round(elapsed, 1), "limit": step["timeout"],
                                   "sizes": sizes, "caps": caps}
                    self._save(job)
                time.sleep(0.1)
        finally:
            # Never gated on poll, which may raise again: a step that ended has nothing left, anything else is stopped.
            handle.kill()
        executor.fetch(step, directory)
        self._check_caps({name: (directory / name).stat().st_size for name in caps if (directory / name).is_file()}, caps)
        if code not in step["ok_exit_codes"]:
            raise RuntimeError(f"{job['tool']} exited with code {code}; see stderr.txt in the run directory.")
        missing = [output["name"] for output in step["outputs"] if output["required"] and not (directory / output["name"]).is_file()]
        if missing:
            raise ValueError(f"{job['tool']} did not produce {', '.join(missing)}.")
        return {"exit_code": code, "argv": step["argv"], "boundary": handle.boundary}

    @staticmethod
    def _check_caps(sizes: dict[str, int], caps: dict[str, int]) -> None:
        over = sorted(name for name, size in sizes.items() if size > caps.get(name, MAX_OUTPUT))
        if over:
            raise ValueError(f"Tool output exceeded its size limit: {', '.join(over)}.")

    @staticmethod
    def _publication_targets(engagement, job: dict, targets: list[Target]) -> list[Target]:
        """The targets a run's published inventory may name; an import names none, so it is held to the typed scope."""
        if job["action"] != "import" or targets:
            return targets
        entries = [entry for entry in map(scope.parse_entry, engagement.rules_of_engagement.allowed_assets) if entry]
        return [entry for entry in entries if not scope.is_blocked(entry, engagement.agent_controls.blocklist)]

    @staticmethod
    def _confine(engagement, before: AttackSurface, targets: list[Target], provenance: Provenance) -> tuple[int, int]:
        """Keep only what parse created or added that is anchored inside `targets`; returns (dropped, redacted).

        An asset is anchored by its address, a service by its asset, an endpoint by its asset and its own path, a note
        or relationship by the targets its helper recorded in `provenance` (never by a tag or other field), and a
        relationship without them, like a persona, by the hosts it names, all of which must match. A new object's text
        and tags are all this run's: each host they name outside `targets` is replaced by scope.OUTSIDE. On an object
        that existed before, only what `provenance` records as appended is the run's and is redacted so; any other
        changed field is restored and counted as dropped. A new object whose anchor fails is removed, and a changed
        asset whose address fails is restored whole. What is dropped or redacted stays in the run's raw output.
        """
        blocklist = engagement.agent_controls.blocklist
        dropped = redacted = 0

        def scrubbed(text: str) -> str:
            nonlocal redacted
            text, count = scope.redact(text, targets, blocklist)
            redacted += count
            return text

        def settle(item: Any, old: Any, texts: tuple[str, ...]) -> None:
            nonlocal dropped
            if old is None:
                for name in texts:
                    value = getattr(item, name)
                    setattr(item, name, [scrubbed(tag) for tag in value] if isinstance(value, list) else scrubbed(value))
                return
            # Child lists are settled item by item; every other field holds what it held, plus recorded additions.
            for name in (field.name for field in dataclasses.fields(item) if field.name not in SETTLED_APART):
                now, then, added = getattr(item, name), getattr(old, name), provenance.added(item, name)
                if now == then:
                    continue
                if added and isinstance(then, str) and now == then + "".join(added):
                    setattr(item, name, then + "".join(scrubbed(piece) for piece in added))
                elif added and isinstance(then, list) and now == then + added:
                    setattr(item, name, then + [scrubbed(piece) for piece in added])
                else:
                    setattr(item, name, copy.deepcopy(then))
                    dropped += 1

        def at(anchor: Target | None) -> bool:
            return anchor is not None and scope.admitted(anchor, targets, blocklist)

        def anchored(item: Any) -> bool:
            marks = provenance.anchors_of(item)
            return bool(marks) and all(at(mark) for mark in marks)

        def host(address: str) -> Target | None:
            try:
                return scope.host_target(address)
            except ValueError:
                return None

        def service_ok(item: Service, old: Service | None) -> bool:
            settle(item, old, ("name", "protocol", "product", "notes"))
            return True

        def endpoint_ok(item: Endpoint, old: Endpoint | None) -> bool:
            # A path is relative to its asset, or a URL on it; dotted segments are file names, so only hosts count.
            relative = item.path.startswith("/") and not item.path.startswith("//")
            if old is None and (not (relative or "://" in item.path)
                                or not scope.names_admitted([item.path], targets, blocklist, names=False)):
                return False
            settle(item, old, ("method", "role_hint", "notes"))
            return True

        def named(fields: tuple[str, ...]) -> Callable[[Any, Any], bool]:
            def ok(item: Any, old: Any) -> bool:
                # Without a recorded anchor, the hosts it names are its anchor, so it names one and every one matches.
                texts = [getattr(item, field) for field in fields]
                if old is None and not anchored(item) and not (
                        any(scope.hosts_in(text) for text in texts) and scope.names_admitted(texts, targets, blocklist)):
                    return False
                settle(item, old, fields)
                return True
            return ok

        surface = engagement.attack_surface
        previous = {asset.id: asset for asset in before.assets}
        assets = []
        for asset in surface.assets:
            old = previous.get(asset.id)
            if asset == old:
                assets.append(asset)
                continue
            if at(host(old.address if old is not None else asset.address)):
                settle(asset, old, ("name", "notes", "tags"))
                asset.services[:], lost_services = _aligned(asset.services, old.services if old else [], service_ok)
                asset.endpoints[:], lost_endpoints = _aligned(asset.endpoints, old.endpoints if old else [], endpoint_ok)
                dropped += lost_services + lost_endpoints
                assets.append(asset)
            elif old is not None:
                dropped += max(1, sum(item not in old.services for item in asset.services)
                               + sum(item not in old.endpoints for item in asset.endpoints))
                assets.append(old)
            else:
                dropped += 1 + len(asset.services) + len(asset.endpoints)
        surface.assets[:] = assets
        notes = {note.id: note for note in before.discovery_notes}
        kept_notes = []
        for note in surface.discovery_notes:
            old_note = notes.get(note.id)
            if old_note is not None or anchored(note):
                settle(note, old_note, ("title", "detail", "source", "tags"))
                kept_notes.append(note)
            else:
                dropped += 1
        surface.discovery_notes[:] = kept_notes
        for name, fields in (("relationships", ("source", "target", "relationship_type", "notes")),
                             ("personas", ("name", "role", "notes"))):
            current, earlier = getattr(surface, name), getattr(before, name)
            current[:], lost = _aligned(current, earlier, named(fields))
            dropped += lost
        _renumber(surface.assets, {asset.id for asset in before.assets}, "AST")
        _renumber(surface.discovery_notes, {note.id for note in before.discovery_notes}, "DSC")
        return dropped, redacted

    @staticmethod
    def _followups(engagement):
        known = {(item.title, item.target_asset_id) for item in engagement.test_cases}
        ids = {item.id for item in engagement.test_cases}
        added = 0
        for item in TestCaseGenerator().generate(engagement):
            key = (item.title, item.target_asset_id)
            if key in known:
                continue
            index = len(ids) + 1
            while f"TST-{index:04d}" in ids:
                index += 1
            item.id = f"TST-{index:04d}"
            engagement.test_cases.append(item)
            ids.add(item.id)
            known.add(key)
            added += 1
        return added
