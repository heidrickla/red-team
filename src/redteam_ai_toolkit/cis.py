from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from redteam_ai_toolkit.matching import matched_keywords
from redteam_ai_toolkit.models import Engagement


@dataclass(frozen=True)
class CisControl:
    id: str
    name: str
    summary: str
    key_safeguards: list[str]
    keywords: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    def label(self) -> str:
        return f"{self.id} {self.name}"


@dataclass(frozen=True)
class CisMappingSuggestion:
    control: CisControl
    score: int
    matched_keywords: list[str]

    def to_json(self) -> dict[str, Any]:
        return {
            "control": self.control.to_json(),
            "score": self.score,
            "matched_keywords": self.matched_keywords,
        }


class CisRegistry:
    def __init__(self, controls: list[CisControl] | None = None) -> None:
        self._controls = {control.id: control for control in controls or default_cis_controls()}

    def list(self) -> list[CisControl]:
        return sorted(self._controls.values(), key=lambda item: item.id)

    def get(self, control_id: str) -> CisControl:
        key = _normalize_id(control_id)
        try:
            return self._controls[key]
        except KeyError as exc:
            available = ", ".join(sorted(self._controls))
            raise KeyError(
                f"Unknown CIS control '{control_id}'. Available controls: {available}"
            ) from exc

    def contains(self, control_id: str) -> bool:
        return _normalize_id(control_id) in self._controls


class CisMapper:
    """Suggest CIS Critical Security Controls (v8) for reviewed findings.

    Mappings point at the defensive control that would mitigate a finding, to
    support remediation and reporting. Suggestions are heuristic and never
    applied automatically; an operator confirms a mapping explicitly.
    """

    def __init__(self, registry: CisRegistry | None = None) -> None:
        self.registry = registry or CisRegistry()

    def suggest_for_text(self, text: str, limit: int = 5) -> list[CisMappingSuggestion]:
        suggestions: list[CisMappingSuggestion] = []
        for control in self.registry.list():
            matched = matched_keywords(control.keywords, text)
            if matched:
                suggestions.append(
                    CisMappingSuggestion(
                        control=control,
                        score=len(matched),
                        matched_keywords=matched,
                    )
                )
        suggestions.sort(key=lambda item: (-item.score, item.control.id))
        return suggestions[:limit]

    def suggest_for_finding(
        self, engagement: Engagement, finding_id: str, limit: int = 5
    ) -> list[CisMappingSuggestion]:
        return self.suggest_for_text(self._finding_corpus(engagement, finding_id), limit=limit)

    def _finding_corpus(self, engagement: Engagement, finding_id: str) -> str:
        finding = next((item for item in engagement.findings if item.id == finding_id), None)
        if finding is None:
            known = ", ".join(item.id for item in engagement.findings) or "none"
            raise KeyError(f"Unknown finding '{finding_id}'. Known findings: {known}")
        parts = [finding.title, finding.summary, finding.impact, finding.remediation]
        parts.extend(finding.reproduction_steps)
        evidence_ids = set(finding.evidence_ids)
        for evidence in engagement.evidence:
            if evidence.id in evidence_ids:
                parts.extend([evidence.title, evidence.source, evidence.content])
        return "\n".join(part for part in parts if part)


def coverage(engagement: Engagement, registry: CisRegistry | None = None) -> list[CisControl]:
    """The distinct CIS controls already linked to findings, in id order."""

    registry = registry or CisRegistry()
    seen: set[str] = set()
    controls: list[CisControl] = []
    for finding in engagement.findings:
        for control_id in finding.cis_control_ids:
            key = _normalize_id(control_id)
            if key in seen or not registry.contains(control_id):
                continue
            seen.add(key)
            controls.append(registry.get(control_id))
    return sorted(controls, key=lambda item: item.id)


def _normalize_id(control_id: str) -> str:
    return control_id.strip().upper()


def default_cis_controls() -> list[CisControl]:
    return [
        CisControl(
            id="CIS-01",
            name="Inventory and Control of Enterprise Assets",
            summary="Actively manage all enterprise assets so only authorized devices are present.",
            key_safeguards=[
                "Maintain a detailed, current asset inventory.",
                "Detect and address unauthorized assets.",
            ],
            keywords=["asset inventory", "unauthorized device", "unknown host", "rogue device", "unmanaged asset"],
        ),
        CisControl(
            id="CIS-02",
            name="Inventory and Control of Software Assets",
            summary="Actively manage software so only authorized software is installed and can execute.",
            key_safeguards=[
                "Maintain an inventory of authorized software.",
                "Remove or block unauthorized and unsupported software.",
            ],
            keywords=["software inventory", "unauthorized software", "unsupported software", "shadow it", "unapproved application"],
        ),
        CisControl(
            id="CIS-03",
            name="Data Protection",
            summary="Identify, classify, and protect data through its lifecycle.",
            key_safeguards=[
                "Classify and inventory sensitive data.",
                "Encrypt sensitive data at rest and in transit; control access.",
            ],
            keywords=["data protection", "data classification", "sensitive data exposure", "data leak", "unencrypted data", "encryption at rest", "data in transit"],
        ),
        CisControl(
            id="CIS-04",
            name="Secure Configuration of Enterprise Assets and Software",
            summary="Establish and maintain secure configuration baselines for assets and software.",
            key_safeguards=[
                "Apply and enforce secure configuration baselines.",
                "Disable default accounts and unnecessary services.",
            ],
            keywords=["secure configuration", "misconfiguration", "default credential", "default password", "hardening", "insecure default", "security header"],
        ),
        CisControl(
            id="CIS-05",
            name="Account Management",
            summary="Manage the lifecycle of accounts and credentials.",
            key_safeguards=[
                "Inventory accounts and disable dormant ones.",
                "Enforce unique, managed credentials and least privilege for accounts.",
            ],
            keywords=["account management", "dormant account", "shared account", "orphaned account", "service account", "credential lifecycle"],
        ),
        CisControl(
            id="CIS-06",
            name="Access Control Management",
            summary="Grant, manage, and revoke access rights based on need and least privilege.",
            key_safeguards=[
                "Enforce least privilege and role-based access.",
                "Require MFA and centralized access control.",
            ],
            keywords=["access control", "least privilege", "authorization bypass", "privilege escalation", "idor", "missing mfa", "broken access control", "excessive privilege"],
        ),
        CisControl(
            id="CIS-07",
            name="Continuous Vulnerability Management",
            summary="Continuously identify, assess, and remediate vulnerabilities.",
            key_safeguards=[
                "Run authenticated vulnerability scans on a cadence.",
                "Patch and remediate on a risk-prioritized schedule.",
            ],
            keywords=["vulnerability management", "unpatched", "known vulnerability", "outdated component", "missing patch", "cve", "end of life"],
        ),
        CisControl(
            id="CIS-08",
            name="Audit Log Management",
            summary="Collect, protect, and review audit logs of events.",
            key_safeguards=[
                "Enable and centralize security-relevant logging.",
                "Protect, retain, and review logs.",
            ],
            keywords=["audit log", "logging failure", "insufficient logging", "no logging", "log tampering", "missing audit trail"],
        ),
        CisControl(
            id="CIS-09",
            name="Email and Web Browser Protections",
            summary="Reduce the attack surface of email and web browsers.",
            key_safeguards=[
                "Enforce email authentication and filtering.",
                "Harden browsers and block malicious content.",
            ],
            keywords=["phishing", "malicious link", "email spoofing", "browser exploit", "spf", "dkim", "dmarc"],
        ),
        CisControl(
            id="CIS-10",
            name="Malware Defenses",
            summary="Prevent or control the installation and execution of malicious software.",
            key_safeguards=[
                "Deploy and update anti-malware controls.",
                "Restrict execution of untrusted code.",
            ],
            keywords=["malware", "web shell", "webshell", "ransomware", "malicious software", "trojan"],
        ),
        CisControl(
            id="CIS-11",
            name="Data Recovery",
            summary="Establish and test data recovery to restore in-scope assets.",
            key_safeguards=[
                "Maintain automated, protected backups.",
                "Test recovery periodically.",
            ],
            keywords=["backup", "data recovery", "no backup", "restore failure", "ransomware recovery"],
        ),
        CisControl(
            id="CIS-12",
            name="Network Infrastructure Management",
            summary="Establish, maintain, and secure network infrastructure.",
            key_safeguards=[
                "Maintain secure network device configuration.",
                "Segment networks and control traffic flows.",
            ],
            keywords=["network segmentation", "flat network", "insecure network device", "network infrastructure", "firewall rule", "open port"],
        ),
        CisControl(
            id="CIS-13",
            name="Network Monitoring and Defense",
            summary="Operate processes and tooling to detect and respond to network threats.",
            key_safeguards=[
                "Deploy network detection and alerting.",
                "Monitor traffic for anomalies and intrusion.",
            ],
            keywords=["network monitoring", "intrusion detection", "no detection", "lateral movement", "undetected", "traffic anomaly"],
        ),
        CisControl(
            id="CIS-14",
            name="Security Awareness and Skills Training",
            summary="Establish a security awareness program to reduce human risk.",
            key_safeguards=[
                "Train the workforce on security awareness.",
                "Reinforce role-specific secure behavior.",
            ],
            keywords=["security awareness", "social engineering", "user training", "phishing susceptibility"],
        ),
        CisControl(
            id="CIS-15",
            name="Service Provider Management",
            summary="Manage security of third-party service providers holding data or systems.",
            key_safeguards=[
                "Inventory and assess service providers.",
                "Set and monitor provider security requirements.",
            ],
            keywords=["service provider", "third party", "vendor risk", "supply chain", "third-party access"],
        ),
        CisControl(
            id="CIS-16",
            name="Application Software Security",
            summary="Manage the security lifecycle of in-house and acquired software.",
            key_safeguards=[
                "Integrate security into the development lifecycle.",
                "Test applications and remediate weaknesses.",
            ],
            keywords=["injection", "sql injection", "xss", "cross-site scripting", "insecure deserialization", "application security", "ssrf", "input validation", "code injection"],
        ),
        CisControl(
            id="CIS-17",
            name="Incident Response Management",
            summary="Establish and maintain an incident response capability.",
            key_safeguards=[
                "Define and test an incident response plan.",
                "Assign roles and establish reporting.",
            ],
            keywords=["incident response", "no incident plan", "breach response", "detection and response"],
        ),
        CisControl(
            id="CIS-18",
            name="Penetration Testing",
            summary="Test the effectiveness and resiliency of controls through authorized simulation.",
            key_safeguards=[
                "Conduct scoped, authorized penetration tests.",
                "Remediate and retest identified weaknesses.",
            ],
            keywords=["penetration testing", "pentest", "attack simulation", "control validation", "retest"],
        ),
    ]
