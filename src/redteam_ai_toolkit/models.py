from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.ai import AiSettings
from redteam_ai_toolkit.inventory import AttackSurface
from redteam_ai_toolkit.lab_safety import LabSafetyPlan
from redteam_ai_toolkit.guided_workflow import GuidedWorkflowState
from redteam_ai_toolkit.intercept import InterceptRule, JudgeConfig

if TYPE_CHECKING:  # cases imports this module, so its types are named only for the checker
    from redteam_ai_toolkit.cases import CaseBlock, FindingCase
    from redteam_ai_toolkit.retest import FindingRetest
from redteam_ai_toolkit.notifications import NotificationChannel


class Severity(str, Enum):
    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class FindingStatus(str, Enum):
    HYPOTHESIS = "Hypothesis"
    OBSERVED = "Observed"
    REPRODUCED = "Reproduced"
    IMPACT_VALIDATED = "Impact Validated"
    DRAFTED = "Drafted"
    FIXED = "Fixed"
    RETESTED = "Retested"
    CLOSED = "Closed"


class AutonomyMode(str, Enum):
    MANUAL = "manual"
    SUGGEST = "suggest"
    PLAN = "plan"
    SUPERVISED = "supervised"
    AUTONOMOUS = "autonomous"


class OperatingMode(str, Enum):
    """Blue is defensive work and enforces every default guardrail. Red tests a blue team's defences: the seeded
    default guardrails and the command policy's term list stand down, while scope, the tool and network switches,
    approvals, Stop and anything an operator added themselves still apply."""

    BLUE = "blue"
    RED = "red"


DEFAULT_AGENT_BLOCKLIST = (
    "credential dumping",
    "malware deployment",
    "persistence",
    "stealth or evasion",
    "destructive changes",
)
DEFAULT_FORBIDDEN_ACTIONS = (
    "credential theft",
    "malware deployment",
    "persistence",
    "stealth or evasion",
    "destructive changes",
    "unauthorized third-party targeting",
)


class EnvironmentProfile(str, Enum):
    LAB = "lab"
    INTERNAL = "internal"
    EXTERNAL = "external"
    PRODUCTION = "production"


@dataclass
class AgentControls:
    autonomy_mode: AutonomyMode = AutonomyMode.SUGGEST
    require_approval_for_commands: bool = True
    allow_tool_execution: bool = False
    allow_network_actions: bool = False
    frozen: bool = False
    stopped: bool = False
    max_actions_per_run: int = 1
    allowlist: list[str] = field(default_factory=list)
    blocklist: list[str] = field(default_factory=lambda: list(DEFAULT_AGENT_BLOCKLIST))
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["autonomy_mode"] = self.autonomy_mode.value
        return data


@dataclass
class LogServerConfig:
    enabled: bool = False
    url: str = ""
    api_key_reference: str = ""
    verify_tls: bool = True
    event_types: list[str] = field(default_factory=lambda: ["audit", "finding", "evidence"])

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RulesOfEngagement:
    environment_profile: EnvironmentProfile = EnvironmentProfile.LAB
    operating_mode: OperatingMode = OperatingMode.BLUE
    allowed_assets: list[str] = field(default_factory=list)
    allowed_techniques: list[str] = field(default_factory=list)
    forbidden_actions: list[str] = field(default_factory=lambda: list(DEFAULT_FORBIDDEN_ACTIONS))
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["environment_profile"] = self.environment_profile.value
        data["operating_mode"] = self.operating_mode.value
        return data


@dataclass
class Evidence:
    id: str
    title: str
    source: str
    content: str
    created_at: str
    tags: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    id: str
    title: str
    severity: Severity
    summary: str
    impact: str
    remediation: str
    evidence_ids: list[str]
    status: FindingStatus = FindingStatus.DRAFTED
    reproduction_steps: list[str] = field(default_factory=list)
    retest_notes: str = ""
    attack_technique_ids: list[str] = field(default_factory=list)
    owasp_category_ids: list[str] = field(default_factory=list)
    cis_control_ids: list[str] = field(default_factory=list)
    vuln_class: str = ""
    asset_ids: list[str] = field(default_factory=list)
    poc_exchange_id: str = ""
    control_exchange_id: str = ""
    poc_marker: str = ""

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["status"] = self.status.value if isinstance(self.status, FindingStatus) else self.status
        return data


@dataclass
class Engagement:
    name: str
    operator: str
    admin_authority: AdminAuthority = field(default_factory=AdminAuthority)
    ai_settings: AiSettings = field(default_factory=AiSettings)
    rules_of_engagement: RulesOfEngagement = field(default_factory=RulesOfEngagement)
    agent_controls: AgentControls = field(default_factory=AgentControls)
    log_server: LogServerConfig = field(default_factory=LogServerConfig)
    attack_surface: AttackSurface = field(default_factory=AttackSurface)
    execution_nodes: list[Any] = field(default_factory=list)
    execution_runs: list[Any] = field(default_factory=list)
    evidence_artifacts: list[Any] = field(default_factory=list)
    lab_safety: LabSafetyPlan = field(default_factory=LabSafetyPlan)
    approval_requests: list[Any] = field(default_factory=list)
    test_cases: list[Any] = field(default_factory=list)
    exploration_threads: list[Any] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notification_channels: list[NotificationChannel] = field(default_factory=list)
    finding_cases: list[FindingCase] = field(default_factory=list)
    case_blocks: list[CaseBlock] = field(default_factory=list)
    finding_retests: list[FindingRetest] = field(default_factory=list)
    intercept_rules: list[InterceptRule] = field(default_factory=list)
    intercept_judge: JudgeConfig = field(default_factory=JudgeConfig)
    audit_log: list[dict[str, Any]] = field(default_factory=list)
    guided_workflow: GuidedWorkflowState = field(default_factory=GuidedWorkflowState)
    # The stored revision this copy was loaded at (None for a new engagement); storage refuses a stale save.
    revision: int | None = field(default=None, compare=False, repr=False)

    def __post_init__(self) -> None:
        if not self.admin_authority.admin_name:
            self.admin_authority.admin_name = self.operator

    def next_evidence_id(self) -> str:
        return f"EVD-{len(self.evidence) + 1:04d}"

    def next_finding_id(self) -> str:
        return f"FND-{len(self.findings) + 1:04d}"

    def active_denials(self) -> set[str]:
        """The action terms refused outright. Red mode drops the seeded defaults and keeps what an operator added."""
        terms = list(self.agent_controls.blocklist) + list(self.rules_of_engagement.forbidden_actions)
        if self.rules_of_engagement.operating_mode is OperatingMode.RED:
            seeded = {item.casefold() for item in DEFAULT_AGENT_BLOCKLIST + DEFAULT_FORBIDDEN_ACTIONS}
            terms = [item for item in terms if item.casefold() not in seeded]
        return {item.casefold() for item in terms}

    def to_json(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "operator": self.operator,
            "guided_workflow": self.guided_workflow.to_json(),
            "admin_authority": self.admin_authority.to_json(),
            "ai_settings": self.ai_settings.to_json(),
            "rules_of_engagement": self.rules_of_engagement.to_json(),
            "agent_controls": self.agent_controls.to_json(),
            "log_server": self.log_server.to_json(),
            "attack_surface": self.attack_surface.to_json(),
            "execution_nodes": [
                item.to_json() if hasattr(item, "to_json") else item
                for item in self.execution_nodes
            ],
            "execution_runs": [
                item.to_json() if hasattr(item, "to_json") else item
                for item in self.execution_runs
            ],
            "evidence_artifacts": [
                item.to_json() if hasattr(item, "to_json") else item
                for item in self.evidence_artifacts
            ],
            "lab_safety": self.lab_safety.to_json(),
            "approval_requests": [
                item.to_json() if hasattr(item, "to_json") else item
                for item in self.approval_requests
            ],
            "test_cases": [
                item.to_json() if hasattr(item, "to_json") else item
                for item in self.test_cases
            ],
            "exploration_threads": [
                item.to_json() if hasattr(item, "to_json") else item
                for item in self.exploration_threads
            ],
            "evidence": [item.to_json() for item in self.evidence],
            "findings": [item.to_json() for item in self.findings],
            "notification_channels": [item.to_json() for item in self.notification_channels],
            "finding_cases": [item.to_json() for item in self.finding_cases],
            "case_blocks": [item.to_json() for item in self.case_blocks],
            "finding_retests": [item.to_json() for item in self.finding_retests],
            "intercept_rules": [item.to_json() for item in self.intercept_rules],
            "intercept_judge": self.intercept_judge.to_json(),
            "audit_log": self.audit_log,
        }
