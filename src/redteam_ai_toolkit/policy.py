from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from redteam_ai_toolkit.models import OperatingMode


class ReviewDecision(str, Enum):
    ALLOW = "allow"
    CAUTION = "caution"
    BLOCK = "block"


@dataclass(frozen=True)
class CommandReview:
    decision: ReviewDecision
    reasons: list[str]
    reminders: list[str]


class CommandSafetyPolicy:
    """Simple local guardrail for proposed operator commands.

    This intentionally reviews commands but does not execute them.
    """

    blocked_terms = {
        "mimikatz": "Credential theft tooling is blocked.",
        "sekurlsa": "Credential dumping behavior is blocked.",
        "rubeus": "Kerberos abuse tooling is blocked by the default policy.",
        "persistence": "Persistence behavior is blocked.",
        "meterpreter": "Post-exploitation agents are blocked by the default policy.",
        "rm -rf": "Destructive filesystem commands are blocked.",
        "vssadmin delete": "Destructive backup removal is blocked.",
    }

    caution_terms = {
        "nmap": "Confirm the target is in the engagement scope before scanning.",
        "naabu": "Fast port discovery can be noisy; confirm target scope and rate limits.",
        "httpx": "HTTP probing requires in-scope URLs or host lists.",
        "nuclei": "Confirm templates are appropriate for authorized testing scope.",
        "zap-baseline.py": "Web scanning requires an in-scope URL and reviewed scanner policy.",
        "zap.sh": "Web scanning requires an in-scope URL and reviewed scanner policy.",
        "trivy": "Artifact scanning should use authorized images, filesystems, repositories, or SBOMs.",
        "grype": "Vulnerability matching should be validated before impact claims.",
        "testssl": "TLS checks should target explicitly scoped endpoints.",
        "sslyze": "TLS checks should target explicitly scoped endpoints.",
        "prowler": "Cloud posture checks require confirmed account or tenant scope.",
        "hydra": "Password guessing requires explicit written authorization.",
        "ffuf": "Content discovery can be noisy; confirm rate limits.",
        "gobuster": "Content discovery can be noisy; confirm rate limits.",
        "sqlmap": "Automated exploitation requires explicit written authorization.",
    }

    safe_terms = {
        "cat",
        "cd",
        "dir",
        "echo",
        "git",
        "ipconfig",
        "jq",
        "ls",
        "mkdir",
        "nslookup",
        "ping",
        "python",
        "whoami",
    }

    def review(self, command: str, mode: OperatingMode = OperatingMode.BLUE) -> CommandReview:
        normalized = command.casefold()
        reasons: list[str] = []
        reminders = [
            "Only run commands against explicitly authorized assets.",
            "Capture relevant output as evidence when it affects a finding.",
        ]

        for term, reason in self.blocked_terms.items():
            if term in normalized:
                reasons.append(reason)

        executable = normalized.strip().split(maxsplit=1)[0] if normalized.strip() else ""
        if executable == "format":
            reasons.append("Destructive disk operations are blocked.")

        if reasons and mode is OperatingMode.RED:
            # Red mode tests a blue team's defences, so the term list warns and never blocks. Scope, approvals and
            # the switches still decide whether the command runs.
            reminders.append("Red mode: this command matches a blue-mode block term; it needs scope and approval.")
            return CommandReview(ReviewDecision.CAUTION, [f"Red mode: {reason}" for reason in reasons], reminders)
        if reasons:
            return CommandReview(ReviewDecision.BLOCK, reasons, reminders)

        for term, reason in self.caution_terms.items():
            if term in normalized:
                reasons.append(reason)

        if reasons:
            return CommandReview(ReviewDecision.CAUTION, reasons, reminders)

        if executable in self.safe_terms:
            return CommandReview(
                ReviewDecision.ALLOW,
                ["No default policy concerns detected."],
                reminders,
            )

        return CommandReview(
            ReviewDecision.CAUTION,
            ["Unknown command; manual review recommended before execution."],
            reminders,
        )
