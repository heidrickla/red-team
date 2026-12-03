from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from redteam_ai_toolkit.models import Engagement, EnvironmentProfile


@dataclass(frozen=True)
class PolicyPack:
    name: str
    environment_profile: EnvironmentProfile
    summary: str
    allowed_techniques: list[str] = field(default_factory=list)
    forbidden_actions: list[str] = field(default_factory=list)
    agent_allowlist: list[str] = field(default_factory=list)
    agent_blocklist: list[str] = field(default_factory=list)
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["environment_profile"] = self.environment_profile.value
        return data


@dataclass
class PolicyPackApplication:
    pack_name: str
    environment_profile: str
    allowed_techniques_added: list[str] = field(default_factory=list)
    forbidden_actions_added: list[str] = field(default_factory=list)
    agent_allowlist_added: list[str] = field(default_factory=list)
    agent_blocklist_added: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


class PolicyPackRegistry:
    def __init__(self, packs: list[PolicyPack] | None = None) -> None:
        self._packs = {pack.name: pack for pack in packs or default_policy_packs()}

    def list(self) -> list[PolicyPack]:
        return sorted(self._packs.values(), key=lambda item: item.name)

    def get(self, name: str) -> PolicyPack:
        key = name.strip().casefold()
        try:
            return self._packs[key]
        except KeyError as exc:
            available = ", ".join(sorted(self._packs))
            raise KeyError(
                f"Unknown policy pack '{name}'. Available packs: {available}"
            ) from exc

    def contains(self, name: str) -> bool:
        return name.strip().casefold() in self._packs


def _extend_unique(target: list[str], values: list[str]) -> list[str]:
    added: list[str] = []
    for value in values:
        if value not in target:
            target.append(value)
            added.append(value)
    return added


def apply_policy_pack(engagement: Engagement, pack: PolicyPack) -> PolicyPackApplication:
    """Merge a policy pack into the engagement without clobbering custom entries.

    The pack sets the environment profile and appends its allowed techniques,
    forbidden actions, and agent allow/block entries. Existing operator-defined
    entries are preserved; only new values are added. This shapes rules of
    engagement and agent guardrails as data — it never executes anything.
    """

    roe = engagement.rules_of_engagement
    controls = engagement.agent_controls
    roe.environment_profile = pack.environment_profile
    application = PolicyPackApplication(
        pack_name=pack.name,
        environment_profile=pack.environment_profile.value,
        allowed_techniques_added=_extend_unique(roe.allowed_techniques, pack.allowed_techniques),
        forbidden_actions_added=_extend_unique(roe.forbidden_actions, pack.forbidden_actions),
        agent_allowlist_added=_extend_unique(controls.allowlist, pack.agent_allowlist),
        agent_blocklist_added=_extend_unique(controls.blocklist, pack.agent_blocklist),
    )
    if pack.notes:
        roe.notes = f"{roe.notes}\n{pack.notes}".strip() if roe.notes else pack.notes
    return application


# Guardrails every pack inherits, consistent with the toolkit's safe-by-default
# forbidden actions in RulesOfEngagement.
_BASELINE_FORBIDDEN = [
    "credential theft",
    "malware deployment",
    "persistence",
    "stealth or evasion",
    "destructive changes",
    "unauthorized third-party targeting",
]


def default_policy_packs() -> list[PolicyPack]:
    return [
        PolicyPack(
            name="internal-lab",
            environment_profile=EnvironmentProfile.LAB,
            summary="Isolated lab testing of your own software and systems.",
            allowed_techniques=[
                "service enumeration",
                "authenticated web/API testing",
                "authorization boundary testing",
                "configuration review",
                "impact simulation with canary artifacts",
            ],
            forbidden_actions=list(_BASELINE_FORBIDDEN)
            + ["testing outside the isolated lab network"],
            agent_allowlist=["nmap", "httpx", "nuclei", "ffuf", "testssl.sh"],
            agent_blocklist=["data exfiltration", "denial of service"],
            notes="Lab pack: work only within the isolated environment and prefer reversible, simulated impact.",
        ),
        PolicyPack(
            name="external-pentest",
            environment_profile=EnvironmentProfile.EXTERNAL,
            summary="Authorized external penetration test against in-scope, owned assets.",
            allowed_techniques=[
                "external service discovery",
                "web/API vulnerability testing",
                "authentication testing",
                "TLS and configuration review",
            ],
            forbidden_actions=list(_BASELINE_FORBIDDEN)
            + [
                "denial of service or load testing without written approval",
                "social engineering without written approval",
                "targeting assets outside the authorized scope",
            ],
            agent_allowlist=["nmap", "httpx", "nuclei", "sslyze"],
            agent_blocklist=["denial of service", "phishing", "data exfiltration"],
            notes="External pentest pack: stay within the authorized scope window and rules of engagement.",
        ),
        PolicyPack(
            name="cloud",
            environment_profile=EnvironmentProfile.EXTERNAL,
            summary="Cloud security posture and configuration review of owned accounts.",
            allowed_techniques=[
                "cloud posture assessment",
                "IAM and policy review",
                "storage and encryption configuration review",
                "logging and monitoring review",
            ],
            forbidden_actions=list(_BASELINE_FORBIDDEN)
            + [
                "modifying production cloud resources",
                "accessing customer data",
            ],
            agent_allowlist=["prowler", "scoutsuite", "trivy"],
            agent_blocklist=["resource deletion", "privilege change", "data exfiltration"],
            notes="Cloud pack: read-only posture review; do not modify resources or access customer data.",
        ),
        PolicyPack(
            name="active-directory",
            environment_profile=EnvironmentProfile.INTERNAL,
            summary="Internal Active Directory assessment on owned infrastructure.",
            allowed_techniques=[
                "AD enumeration",
                "attack path analysis (graph review)",
                "misconfiguration review",
                "privilege relationship mapping",
            ],
            forbidden_actions=list(_BASELINE_FORBIDDEN)
            + [
                "credential dumping from domain controllers",
                "modifying directory objects",
                "disrupting authentication services",
            ],
            agent_allowlist=["bloodhound", "sharphound-data-review", "nmap"],
            agent_blocklist=["credential dumping", "dcsync", "kerberoasting extraction"],
            notes="AD pack: map relationships and misconfigurations; do not extract credentials or alter the directory.",
        ),
    ]
