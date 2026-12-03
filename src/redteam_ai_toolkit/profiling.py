from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from redteam_ai_toolkit.models import Engagement


class ImpactSimulationType(str, Enum):
    CANARY_FILE = "canary-file"
    HARMLESS_WRITE_CHECK = "harmless-write-check"
    CONFIG_EXPOSURE_REVIEW = "config-exposure-review"
    SERVICE_RESILIENCE_REVIEW = "service-resilience-review"
    PRIVILEGE_BOUNDARY_REVIEW = "privilege-boundary-review"


@dataclass(frozen=True)
class TargetProfile:
    ip_address: str
    likely_role: str
    discovery_steps: list[str]
    safe_validation_steps: list[str]
    impact_simulations: list[str]
    evidence_targets: list[str]
    hardening_questions: list[str]
    warnings: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


class LabTargetProfiler:
    """Create a safe profile plan for IP-only lab systems.

    The profiler does not exploit, persist, or damage systems. It produces a
    discovery and simulation plan that can be reviewed by a human/operator.
    """

    def profile(self, engagement: Engagement, ip_address: str) -> TargetProfile:
        validated_ip = str(ipaddress.ip_address(ip_address))
        allowed_assets = engagement.rules_of_engagement.allowed_assets
        warnings: list[str] = []
        if allowed_assets and validated_ip not in allowed_assets:
            warnings.append(
                f"{validated_ip} is not currently listed in allowed assets; add it before active testing."
            )

        return TargetProfile(
            ip_address=validated_ip,
            likely_role="unknown until service discovery is imported or recorded",
            discovery_steps=[
                "Confirm the IP is part of the isolated lab range.",
                "Perform service discovery with allowlisted tooling and record open ports/services.",
                "Map visible banners, protocols, TLS certificates, and application landing pages.",
                "Create or update attack-surface inventory entries for discovered services and endpoints.",
                "Generate follow-up tests from the learned inventory instead of repeating generic probes.",
            ],
            safe_validation_steps=[
                "Validate access paths using approved lab credentials or explicitly exposed test services.",
                "Prefer read-only checks until a reversible simulation plan is selected.",
                "Use canary markers or harmless write checks only in approved test paths.",
                "Capture command output, screenshots, logs, and before/after state as evidence.",
            ],
            impact_simulations=[
                "Canary file: create and remove a clearly named marker in an approved test directory.",
                "Harmless write check: verify write permission without modifying production-like data.",
                "Config exposure review: record whether sensitive config locations are readable without copying secrets.",
                "Privilege boundary review: document whether the current account can reach privileged functions.",
                "Service resilience review: inspect restart/recovery posture without stopping services.",
            ],
            evidence_targets=[
                "IP address, timestamp, source workstation, and environment profile.",
                "Discovered services and likely software/version.",
                "Approved access method or reason access was unavailable.",
                "Simulation marker path, before/after proof, and cleanup proof.",
                "Hardening recommendation tied to each validated weakness.",
            ],
            hardening_questions=[
                "Which exposed services are unnecessary for the system role?",
                "Which writable locations would enable persistence if this were a real attacker?",
                "Which secrets or configs are readable by accounts that do not need them?",
                "Which logs would detect the simulated action?",
                "Which hardening control would have blocked or limited the simulated impact?",
            ],
            warnings=warnings,
        )
