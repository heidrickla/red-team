"""A failover pool of model providers with a circuit breaker on each, and what sits on top of it.

An engagement can name several models: its Ollama instances and one hosted endpoint. The pool tries
them in order, skips one whose breaker is open, and returns the first usable reply. A member that fails
``threshold`` times in a row opens its breaker for ``cooldown`` seconds (doubling on each repeat, up to
``max_cooldown``); after the cooldown one probe call is let through, and a success closes it. This
ports artex's LLM pool and breaker to the standard library.

Two consumers use it. :func:`reviewer_from_pool` turns the pool into the ``Reviewer`` the intercept
judge calls, and :class:`LlmPlanner` asks it for the next runs to prepare in autonomous mode.

The model is untrusted. The judge's reply is parsed strictly and a failure resolves to ask or deny
(:mod:`redteam_ai_toolkit.intercept`). The planner's reply is parsed strictly too, and every proposal
it yields still goes through ``LiveTools.prepare``, so scope, the allowlist, the blocklist and the deny
rules apply to it exactly as they do to an operator's request. The planner is shown only the allowed
assets, the tool catalog and the outcomes of recent runs, never credentials or evidence bodies.
"""
from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.adapters.base import FieldKind
from redteam_ai_toolkit.ai import (
    AiMessage,
    AiProvider,
    AiProviderType,
    AiSettings,
    HostedAiProvider,
    OllamaAiProvider,
)
from redteam_ai_toolkit.autonomy import AutonomousController, Proposal
from redteam_ai_toolkit.intercept import Reviewer, strip_fence

# The providers return these strings instead of raising when a model answers with nothing.
_EMPTY_REPLIES = {
    "Ollama returned an empty response.",
    "Hosted provider returned an empty response.",
    "Hosted provider returned no choices.",
}
_ERROR_LIMIT = 160


class PoolExhausted(RuntimeError):
    """No member produced a usable reply. ``errors`` maps each member's name to a short reason."""

    def __init__(self, errors: dict[str, str]) -> None:
        self.errors = errors
        detail = "; ".join(f"{name}: {reason}" for name, reason in errors.items()) or "no model is configured"
        super().__init__(f"No model answered ({detail}).")


@dataclass
class Breaker:
    """closed (calls pass), open (calls skipped until the cooldown ends), half-open (one probe)."""

    threshold: int = 3
    cooldown: float = 30.0
    max_cooldown: float = 600.0
    clock: Callable[[], float] = time.monotonic
    failures: int = 0
    trips: int = 0
    opened_at: float | None = None
    probing: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def _current_cooldown(self) -> float:
        return min(self.cooldown * (2 ** max(0, self.trips - 1)), self.max_cooldown)

    def state(self) -> str:
        with self._lock:
            return self._state()

    def _state(self) -> str:
        if self.opened_at is None:
            return "closed"
        if self.clock() - self.opened_at >= self._current_cooldown():
            return "half-open"
        return "open"

    def allow(self) -> bool:
        """True if a call may go through. In half-open state exactly one caller gets the probe."""
        with self._lock:
            state = self._state()
            if state == "closed":
                return True
            if state == "half-open" and not self.probing:
                self.probing = True
                return True
            return False

    def success(self) -> None:
        with self._lock:
            self.failures = 0
            self.trips = 0
            self.opened_at = None
            self.probing = False

    def failure(self) -> None:
        with self._lock:
            self.failures += 1
            if self.probing or self.failures >= self.threshold:
                self.trips += 1
                self.opened_at = self.clock()
            self.probing = False

    def retry_in(self) -> float:
        with self._lock:
            if self.opened_at is None:
                return 0.0
            return max(0.0, self._current_cooldown() - (self.clock() - self.opened_at))


@dataclass
class PoolMember:
    name: str
    provider: AiProvider
    breaker: Breaker = field(default_factory=Breaker)


class ProviderPool:
    """Tries members in order. Implements the ``AiProvider`` protocol, so it drops in where one provider goes."""

    def __init__(self, members: list[PoolMember]) -> None:
        self.members = members

    def complete(self, messages: list[AiMessage]) -> str:
        errors: dict[str, str] = {}
        for member in self.members:
            if not member.breaker.allow():
                errors[member.name] = f"breaker open, retry in {member.breaker.retry_in():.0f}s"
                continue
            try:
                reply = member.provider.complete(messages)
            except Exception as exc:  # any provider failure, including a refused key or a redirect
                member.breaker.failure()
                errors[member.name] = _short(exc)
                continue
            if not str(reply).strip() or str(reply).strip() in _EMPTY_REPLIES:
                member.breaker.failure()
                errors[member.name] = "empty reply"
                continue
            member.breaker.success()
            return str(reply)
        raise PoolExhausted(errors)

    def status(self) -> list[dict[str, Any]]:
        return [
            {"name": item.name, "state": item.breaker.state(), "failures": item.breaker.failures,
             "retry_in": round(item.breaker.retry_in(), 1)}
            for item in self.members
        ]


def _short(exc: Exception) -> str:
    # Provider errors can quote a response body or a URL; keep the type and a clipped message only.
    text = re.sub(r"\s+", " ", str(exc)).strip()
    return f"{type(exc).__name__}: {text[:_ERROR_LIMIT]}" if text else type(exc).__name__


def pool_from_settings(settings: AiSettings, *, threshold: int = 3, cooldown: float = 30.0,
                       clock: Callable[[], float] = time.monotonic) -> ProviderPool:
    """Build the pool: the selected provider first, then every other enabled Ollama instance and the hosted one.

    The offline stand-in never joins; a judge or planner answering from it would only produce noise.
    """
    ollama = [item for item in settings.ollama_instances or [] if item.enabled]
    hosted = settings.hosted_provider
    members: list[PoolMember] = []

    def add_ollama(instance) -> None:
        name = f"ollama:{instance.name or instance.id}"
        if not any(item.name == name for item in members):
            members.append(PoolMember(name, OllamaAiProvider(instance), Breaker(threshold, cooldown, clock=clock)))

    def add_hosted() -> None:
        if hosted is not None and hosted.is_configured() and not any(item.name.startswith("hosted:") for item in members):
            members.append(PoolMember(f"hosted:{hosted.model}", HostedAiProvider(hosted),
                                      Breaker(threshold, cooldown, clock=clock)))

    if settings.provider_type is AiProviderType.HOSTED:
        add_hosted()
    elif settings.provider_type is AiProviderType.OLLAMA:
        primary = settings.default_ollama()
        if primary is not None:
            add_ollama(primary)
    for instance in ollama:
        add_ollama(instance)
    add_hosted()
    return ProviderPool(members)


def reviewer_from_pool(pool: ProviderPool) -> Reviewer:
    """Adapt the pool to the judge's reviewer signature. A pool failure raises, which the judge treats as a failed review."""

    def review(system_prompt: str, description: str) -> str:
        return pool.complete([AiMessage("system", system_prompt), AiMessage("user", description)])

    return review


# -- the planner ---------------------------------------------------------------------------------

MAX_PROPOSALS = 5
_PLANNER_KINDS_ALLOWED = {
    FieldKind.IP, FieldKind.CIDR, FieldKind.ORIGIN, FieldKind.PORTS, FieldKind.PORT, FieldKind.INT,
    FieldKind.CHOICE, FieldKind.DOMAIN, FieldKind.SERVER_NAME,
}
PLANNER_PROMPT = (
    "You plan the next tool runs for an authorized security engagement. Propose at most {limit} runs "
    "that move the work forward, using only the tools listed, only the assets listed as allowed, and "
    "options of the kinds shown. Prefer low-noise checks; do not repeat a run that already succeeded. "
    'Reply with one JSON object and nothing else: {{"proposals":[{{"tool":"...","action":"run",'
    '"options":{{"name":"value"}}}}]}}, or {{"proposals":[]}} when there is nothing useful left to do.'
)


def planner_catalog() -> list[dict[str, Any]]:
    """The runs a model may propose: adapters whose required inputs are plain values (no files or node paths)."""
    out: list[dict[str, Any]] = []
    for (tool, action), adapter in sorted(adapters.registry().items()):
        if action == "import":
            continue
        required_ok = all(item.kind in _PLANNER_KINDS_ALLOWED for item in adapter.fields if item.required)
        if not required_ok:
            continue
        fields = [
            {"name": item.name, "kind": item.kind.value, "required": item.required,
             **({"choices": list(item.choices)} if item.choices else {})}
            for item in adapter.fields if item.kind in _PLANNER_KINDS_ALLOWED
        ]
        out.append({"tool": tool, "action": action, "network": adapter.network, "options": fields})
    return out


def parse_proposals(text: str, catalog: list[dict[str, Any]], limit: int = MAX_PROPOSALS) -> list[Proposal]:
    """Read a planner reply. Anything that is not the exact object, or names an unlisted tool, yields nothing."""
    stripped = strip_fence(text)
    try:
        data = json.loads(stripped)
    except ValueError:
        return []
    if not isinstance(data, dict) or set(data) != {"proposals"} or not isinstance(data["proposals"], list):
        return []
    allowed = {(item["tool"], item["action"]): {field["name"] for field in item["options"]} for item in catalog}
    out: list[Proposal] = []
    for raw in data["proposals"][:limit]:
        if not isinstance(raw, dict) or set(raw) - {"tool", "action", "options"}:
            continue
        key = (str(raw.get("tool", "")), str(raw.get("action", "run")))
        options = raw.get("options", {})
        if key not in allowed or not isinstance(options, dict):
            continue
        if set(options) - allowed[key] or not all(isinstance(v, (str, int)) and not isinstance(v, bool) for v in options.values()):
            continue
        out.append(Proposal(key[0], key[1], "", {name: value for name, value in options.items()}))
    return out


class LlmPlanner:
    """Asks the pool which runs to prepare next. Plugs into ``AutonomousController(planner=...)``."""

    def __init__(self, pool: ProviderPool, *, limit: int = MAX_PROPOSALS) -> None:
        self.pool = pool
        self.limit = limit

    def __call__(self, engagement, recent_runs: list[dict[str, Any]]) -> list[Proposal]:
        catalog = planner_catalog()
        context = {
            "allowed_assets": list(engagement.rules_of_engagement.allowed_assets),
            "tools": catalog,
            "recent_runs": [
                {"tool": job["tool"], "action": job["action"], "status": job["status"],
                 "options": job.get("options", {})}
                for job in recent_runs[:20]
            ],
        }
        try:
            reply = self.pool.complete([
                AiMessage("system", PLANNER_PROMPT.format(limit=self.limit)),
                AiMessage("user", json.dumps(context, sort_keys=True, default=str)),
            ])
        except PoolExhausted:
            return []
        return parse_proposals(reply, catalog, self.limit)


# One pool per workspace, so breaker state survives from one tick to the next while a console runs.
_pools: dict[str, tuple[str, ProviderPool]] = {}
_pools_lock = threading.Lock()


def shared_pool(workspace: str, settings: AiSettings) -> ProviderPool:
    """The workspace's pool, rebuilt only when its AI settings change."""
    fingerprint = json.dumps(settings.to_json(), sort_keys=True)
    with _pools_lock:
        cached = _pools.get(workspace)
        if cached is not None and cached[0] == fingerprint:
            return cached[1]
        pool = pool_from_settings(settings)
        _pools[workspace] = (fingerprint, pool)
        return pool


def controller_for(workspace, *, plan: bool = False) -> AutonomousController:
    """An autonomous controller wired to the workspace's models: a judge reviewer when the judge is on, a planner on request."""
    from pathlib import Path

    from redteam_ai_toolkit.storage import load_engagement

    path = Path(workspace)
    engagement = load_engagement(path)
    pool = shared_pool(str(path.resolve()), engagement.ai_settings)
    has_models = bool(pool.members)
    reviewer = reviewer_from_pool(pool) if engagement.intercept_judge.enabled and has_models else None
    planner = LlmPlanner(pool) if plan and has_models else None
    return AutonomousController(path, reviewer=reviewer, planner=planner)


def workspace_reviewer(workspace) -> Reviewer:
    """A reviewer over the workspace's models, or a refusal when none is configured."""
    from pathlib import Path

    from redteam_ai_toolkit.storage import load_engagement

    path = Path(workspace)
    pool = shared_pool(str(path.resolve()), load_engagement(path).ai_settings)
    if not pool.members:
        raise ValueError("No model is configured; add an Ollama instance or a hosted provider in Settings.")
    return reviewer_from_pool(pool)
