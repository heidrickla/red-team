from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from redteam_ai_toolkit.models import Engagement


class ExplorationStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    EVIDENCE_NEEDED = "evidence-needed"
    READY_FOR_FINDING = "ready-for-finding"
    CLOSED = "closed"


@dataclass
class ExplorationThread:
    id: str
    objective: str
    hypothesis: str
    status: ExplorationStatus = ExplorationStatus.OPEN
    observations: list[str] = field(default_factory=list)
    next_questions: list[str] = field(default_factory=list)
    suggested_actions: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


@dataclass(frozen=True)
class ExplorationPrompt:
    summary: str
    questions: list[str]
    suggested_actions: list[str]
    evidence_targets: list[str]


def next_exploration_id(engagement: Engagement) -> str:
    return f"EXP-{len(engagement.exploration_threads) + 1:04d}"


class ExploratoryPlanner:
    """Generate curiosity-driven investigation prompts for lab vulnerability discovery."""

    def start(self, engagement: Engagement, objective: str) -> ExplorationThread:
        prompt = self.prompt(engagement, objective)
        return ExplorationThread(
            id=next_exploration_id(engagement),
            objective=objective,
            hypothesis=self._initial_hypothesis(objective),
            status=ExplorationStatus.OPEN,
            next_questions=prompt.questions,
            suggested_actions=prompt.suggested_actions,
        )

    def prompt(self, engagement: Engagement, objective: str) -> ExplorationPrompt:
        environment = engagement.rules_of_engagement.environment_profile.value
        assets = engagement.rules_of_engagement.allowed_assets
        asset_text = ", ".join(assets) if assets else "the authorized lab target"
        lab_note = (
            "Because this engagement is marked as lab, prioritize discovery value and clear evidence "
            "over minimizing all noise."
            if environment == "lab"
            else "Prioritize low-noise checks unless the ROE explicitly allows more intrusive validation."
        )

        questions = [
            "What trust boundary, role boundary, or input boundary does this objective touch?",
            "What would prove the behavior is exploitable rather than merely interesting?",
            "What negative test would disprove the current hypothesis?",
            "What evidence would let a developer reproduce and fix it quickly?",
        ]
        suggested_actions = [
            f"Map the reachable surfaces for {asset_text} that relate to the objective.",
            "Try one normal-path request first, then vary one input or permission dimension at a time.",
            "Compare behavior across at least two roles, states, tenants, or object ownership contexts when available.",
            "Save the smallest reproducible request, response, screenshot, or log excerpt as evidence.",
        ]
        evidence_targets = [
            "Exact route, endpoint, screen, command, or API call under test.",
            "Authentication role, object owner, tenant, or permission context.",
            "Expected behavior versus observed behavior.",
            "Minimal reproduction steps and raw evidence IDs.",
        ]
        return ExplorationPrompt(
            summary=f"Exploratory lab plan for: {objective}. {lab_note}",
            questions=questions,
            suggested_actions=suggested_actions,
            evidence_targets=evidence_targets,
        )

    def add_observation(
        self,
        thread: ExplorationThread,
        observation: str,
    ) -> ExplorationThread:
        thread.observations.append(observation)
        thread.status = ExplorationStatus.INVESTIGATING
        thread.next_questions = [
            "Does this observation affect confidentiality, integrity, availability, or authorization?",
            "Can the observation be reproduced from a clean session?",
            "Is the behavior role-, tenant-, state-, or input-dependent?",
        ]
        thread.suggested_actions = [
            "Reproduce the observation once using the smallest possible setup.",
            "Capture before/after evidence and note any required preconditions.",
            "If impact is clear, link evidence and draft a finding; otherwise continue exploring adjacent boundaries.",
        ]
        return thread

    def _initial_hypothesis(self, objective: str) -> str:
        return (
            "There may be a security-relevant boundary, state transition, or validation gap related to "
            f"'{objective}' that can be discovered through controlled lab testing."
        )
