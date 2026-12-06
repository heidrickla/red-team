from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Iterable

from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.policy import CommandSafetyPolicy, ReviewDecision


class ToolCategory(str, Enum):
    RECON = "recon"
    WEB = "web"
    NETWORK = "network"
    VULNERABILITY = "vulnerability"
    CRYPTO = "crypto"
    CLOUD = "cloud"
    ACTIVE_DIRECTORY = "active-directory"
    TELEMETRY = "telemetry"
    EVIDENCE = "evidence"
    REPORTING = "reporting"
    KNOWLEDGE = "knowledge"


class ToolRisk(str, Enum):
    PASSIVE = "passive"
    LOW_NOISE = "low-noise"
    NOISY = "noisy"
    INTRUSIVE = "intrusive"
    BLOCKED_BY_DEFAULT = "blocked-by-default"


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    category: ToolCategory
    risk: ToolRisk
    summary: str
    command_templates: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    evidence_outputs: list[str] = field(default_factory=list)
    safety_notes: list[str] = field(default_factory=list)
    # What the catalog promises: "run", "import" or both. Adapters implement each declared action.
    actions: tuple[str, ...] = ()

    def to_json(self, nodes: Iterable[Any] = ()) -> dict[str, Any]:
        """The catalog entry with its runtime capability; `nodes` are the engagement's execution nodes."""
        from redteam_ai_toolkit.live_tools import tool_capability

        data = asdict(self)
        data["category"] = self.category.value
        data["risk"] = self.risk.value
        data["actions"] = list(self.actions)
        data["runtime"] = tool_capability(self.name, nodes)
        return data


@dataclass(frozen=True)
class ToolPlan:
    tool: ToolDefinition
    objective: str
    suggested_steps: list[str]
    candidate_commands: list[str]
    policy_decisions: dict[str, str]
    warnings: list[str]


class ToolRegistry:
    def __init__(self, tools: list[ToolDefinition] | None = None) -> None:
        self._tools = {tool.name: tool for tool in tools or default_tools()}

    def list(self, category: ToolCategory | None = None) -> list[ToolDefinition]:
        tools = sorted(self._tools.values(), key=lambda item: (item.category.value, item.name))
        if category is None:
            return tools
        return [tool for tool in tools if tool.category is category]

    def get(self, name: str) -> ToolDefinition:
        try:
            return self._tools[name]
        except KeyError as exc:
            available = ", ".join(sorted(self._tools))
            raise KeyError(f"Unknown tool '{name}'. Available tools: {available}") from exc


class ToolPlanner:
    def __init__(
        self,
        registry: ToolRegistry | None = None,
        command_policy: CommandSafetyPolicy | None = None,
    ) -> None:
        self.registry = registry or ToolRegistry()
        self.command_policy = command_policy or CommandSafetyPolicy()

    def plan(self, engagement: Engagement, tool_name: str, objective: str) -> ToolPlan:
        tool = self.registry.get(tool_name)
        warnings = list(tool.safety_notes)
        environment = engagement.rules_of_engagement.environment_profile.value
        if engagement.agent_controls.allowlist and tool_name not in engagement.agent_controls.allowlist:
            warnings.insert(
                0,
                f"Tool '{tool_name}' is not in the agent allowlist; require explicit human approval.",
            )
        denied = engagement.active_denials()
        if tool_name.casefold() in denied:
            warnings.insert(0, f"Tool '{tool_name}' is in the agent blocklist.")
        objective_text = objective.casefold()
        for blocked_item in sorted(denied & {item.casefold() for item in engagement.agent_controls.blocklist}):
            if blocked_item in objective_text:
                warnings.insert(0, f"Objective references blocklisted item: {blocked_item}.")
        if tool.risk in {ToolRisk.NOISY, ToolRisk.INTRUSIVE, ToolRisk.BLOCKED_BY_DEFAULT}:
            if environment == "lab":
                warnings.insert(
                    0,
                    "Lab profile: noisy or intrusive validation is acceptable when the target is in scope.",
                )
            else:
                warnings.insert(
                    0,
                    "Confirm this activity is explicitly authorized in the rules of engagement.",
                )

        if not engagement.rules_of_engagement.allowed_assets:
            warnings.append("No allowed assets are recorded for this engagement yet.")

        candidate_commands = tool.command_templates[:]
        policy_decisions: dict[str, str] = {}
        for command in candidate_commands:
            review = self.command_policy.review(command, engagement.rules_of_engagement.operating_mode)
            policy_decisions[command] = review.decision.value
            if review.decision is ReviewDecision.BLOCK:
                warnings.extend(review.reasons)
            elif review.decision is ReviewDecision.CAUTION:
                warnings.extend(review.reasons)

        suggested_steps = [
            "Confirm the objective maps to the written rules of engagement.",
            "Select an in-scope asset and replace placeholders before running any command.",
            "Run the least intrusive command that can answer the objective.",
            "Save output as evidence and link it to any drafted finding.",
        ]

        return ToolPlan(
            tool=tool,
            objective=objective,
            suggested_steps=suggested_steps,
            candidate_commands=candidate_commands,
            policy_decisions=policy_decisions,
            warnings=dedupe(warnings),
        )


def dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def default_tools() -> list[ToolDefinition]:
    """The catalog, assembled from the adapter modules that also implement each tool."""
    from redteam_ai_toolkit.adapters import catalog

    return catalog()
