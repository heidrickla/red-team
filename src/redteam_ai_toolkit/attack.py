from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from redteam_ai_toolkit.matching import matched_keywords
from redteam_ai_toolkit.models import Engagement


class AttackTactic(str, Enum):
    RECONNAISSANCE = "reconnaissance"
    RESOURCE_DEVELOPMENT = "resource-development"
    INITIAL_ACCESS = "initial-access"
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege-escalation"
    DEFENSE_EVASION = "defense-evasion"
    CREDENTIAL_ACCESS = "credential-access"
    DISCOVERY = "discovery"
    LATERAL_MOVEMENT = "lateral-movement"
    COLLECTION = "collection"
    COMMAND_AND_CONTROL = "command-and-control"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


# MITRE ATT&CK Enterprise tactic identifiers, kept alongside the enum so reports
# can cite the canonical TA-id without hard-coding it at every call site.
TACTIC_IDS: dict[AttackTactic, str] = {
    AttackTactic.RECONNAISSANCE: "TA0043",
    AttackTactic.RESOURCE_DEVELOPMENT: "TA0042",
    AttackTactic.INITIAL_ACCESS: "TA0001",
    AttackTactic.EXECUTION: "TA0002",
    AttackTactic.PERSISTENCE: "TA0003",
    AttackTactic.PRIVILEGE_ESCALATION: "TA0004",
    AttackTactic.DEFENSE_EVASION: "TA0005",
    AttackTactic.CREDENTIAL_ACCESS: "TA0006",
    AttackTactic.DISCOVERY: "TA0007",
    AttackTactic.LATERAL_MOVEMENT: "TA0008",
    AttackTactic.COLLECTION: "TA0009",
    AttackTactic.COMMAND_AND_CONTROL: "TA0011",
    AttackTactic.EXFILTRATION: "TA0010",
    AttackTactic.IMPACT: "TA0040",
}


def tactic_id(tactic: AttackTactic) -> str:
    return TACTIC_IDS[tactic]


def tactic_label(tactic: AttackTactic) -> str:
    """Human-readable tactic name, e.g. ``Initial Access``."""

    return tactic.value.replace("-", " ").title()


@dataclass(frozen=True)
class AttackTechnique:
    id: str
    name: str
    tactics: list[AttackTactic]
    summary: str
    detection_guidance: list[str]
    keywords: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["tactics"] = [tactic.value for tactic in self.tactics]
        return data

    def label(self) -> str:
        tactics = ", ".join(tactic_label(tactic) for tactic in self.tactics)
        return f"{self.id} {self.name} ({tactics})"


@dataclass(frozen=True)
class AttackMappingSuggestion:
    technique: AttackTechnique
    score: int
    matched_keywords: list[str]

    def to_json(self) -> dict[str, Any]:
        return {
            "technique": self.technique.to_json(),
            "score": self.score,
            "matched_keywords": self.matched_keywords,
        }


class AttackRegistry:
    def __init__(self, techniques: list[AttackTechnique] | None = None) -> None:
        self._techniques = {
            technique.id: technique for technique in techniques or default_attack_techniques()
        }

    def list(self, tactic: AttackTactic | None = None) -> list[AttackTechnique]:
        techniques = sorted(self._techniques.values(), key=lambda item: item.id)
        if tactic is None:
            return techniques
        return [technique for technique in techniques if tactic in technique.tactics]

    def get(self, technique_id: str) -> AttackTechnique:
        key = technique_id.strip().upper()
        try:
            return self._techniques[key]
        except KeyError as exc:
            available = ", ".join(sorted(self._techniques))
            raise KeyError(
                f"Unknown ATT&CK technique '{technique_id}'. Available techniques: {available}"
            ) from exc

    def contains(self, technique_id: str) -> bool:
        return technique_id.strip().upper() in self._techniques


class AttackMapper:
    """Suggest ATT&CK techniques for reviewed evidence and findings.

    Suggestions are heuristic keyword matches meant to *support* an analyst's
    reporting decision. They are never applied automatically; an operator
    confirms a mapping explicitly. Mappings document observed behavior for
    reporting and detection engineering, not authorization to act.
    """

    def __init__(self, registry: AttackRegistry | None = None) -> None:
        self.registry = registry or AttackRegistry()

    def suggest_for_text(self, text: str, limit: int = 8) -> list[AttackMappingSuggestion]:
        suggestions: list[AttackMappingSuggestion] = []
        for technique in self.registry.list():
            matched = matched_keywords(technique.keywords, text)
            if matched:
                suggestions.append(
                    AttackMappingSuggestion(
                        technique=technique,
                        score=len(matched),
                        matched_keywords=matched,
                    )
                )
        suggestions.sort(key=lambda item: (-item.score, item.technique.id))
        return suggestions[:limit]

    def suggest_for_finding(
        self, engagement: Engagement, finding_id: str, limit: int = 8
    ) -> list[AttackMappingSuggestion]:
        return self.suggest_for_text(self._finding_corpus(engagement, finding_id), limit=limit)

    def _finding_corpus(self, engagement: Engagement, finding_id: str) -> str:
        finding = next(
            (item for item in engagement.findings if item.id == finding_id), None
        )
        if finding is None:
            known = ", ".join(item.id for item in engagement.findings) or "none"
            raise KeyError(f"Unknown finding '{finding_id}'. Known findings: {known}")
        parts = [finding.title, finding.summary, finding.impact]
        parts.extend(finding.reproduction_steps)
        evidence_ids = set(finding.evidence_ids)
        for evidence in engagement.evidence:
            if evidence.id in evidence_ids:
                parts.extend([evidence.title, evidence.source, evidence.content])
        return "\n".join(part for part in parts if part)


def coverage_by_tactic(
    engagement: Engagement, registry: AttackRegistry | None = None
) -> dict[AttackTactic, list[AttackTechnique]]:
    """Group the techniques already linked to findings by ATT&CK tactic."""

    registry = registry or AttackRegistry()
    coverage: dict[AttackTactic, list[AttackTechnique]] = {}
    seen: set[str] = set()
    for finding in engagement.findings:
        for technique_id in finding.attack_technique_ids:
            if technique_id in seen or not registry.contains(technique_id):
                continue
            seen.add(technique_id)
            technique = registry.get(technique_id)
            for tactic in technique.tactics:
                coverage.setdefault(tactic, []).append(technique)
    return coverage


def default_attack_techniques() -> list[AttackTechnique]:
    return [
        AttackTechnique(
            id="T1595",
            name="Active Scanning",
            tactics=[AttackTactic.RECONNAISSANCE],
            summary="Probing target infrastructure with active network or vulnerability scans.",
            detection_guidance=[
                "Alert on bursts of connection attempts across many ports or hosts.",
                "Correlate scanner user-agents and request patterns in web logs.",
            ],
            keywords=["scan", "scanning", "nmap", "port scan", "vulnerability scan", "naabu", "masscan"],
        ),
        AttackTechnique(
            id="T1592",
            name="Gather Victim Host Information",
            tactics=[AttackTactic.RECONNAISSANCE],
            summary="Collecting details about target hosts such as software, versions, and configuration.",
            detection_guidance=[
                "Watch for fingerprinting requests against version and banner endpoints.",
            ],
            keywords=["banner", "fingerprint", "version disclosure", "host information", "service detection"],
        ),
        AttackTechnique(
            id="T1588",
            name="Obtain Capabilities",
            tactics=[AttackTactic.RESOURCE_DEVELOPMENT],
            summary="Acquiring tooling, exploits, or certificates to support later operations.",
            detection_guidance=[
                "Track threat-intel on tooling and certificates associated with adversary activity.",
                "For authorized testing, document the tools staged so blue-team can baseline them.",
            ],
            keywords=["obtain capability", "acquire tool", "exploit acquisition", "staged tooling", "purchased exploit"],
        ),
        AttackTechnique(
            id="T1190",
            name="Exploit Public-Facing Application",
            tactics=[AttackTactic.INITIAL_ACCESS],
            summary="Abusing a weakness in an internet- or network-facing application to gain access.",
            detection_guidance=[
                "Alert on anomalous requests to application endpoints and WAF blocks.",
                "Monitor for unexpected application errors following crafted input.",
            ],
            keywords=[
                "sql injection",
                "sqli",
                "rce",
                "remote code execution",
                "deserialization",
                "public-facing",
                "web application",
                "ssrf",
                "path traversal",
                "file upload",
                "injection",
            ],
        ),
        AttackTechnique(
            id="T1078",
            name="Valid Accounts",
            tactics=[
                AttackTactic.INITIAL_ACCESS,
                AttackTactic.PERSISTENCE,
                AttackTactic.PRIVILEGE_ESCALATION,
                AttackTactic.DEFENSE_EVASION,
            ],
            summary="Using legitimate credentials to access, persist, or escalate within an environment.",
            detection_guidance=[
                "Alert on logins from unusual locations, times, or impossible travel.",
                "Review use of dormant, default, or shared accounts.",
            ],
            keywords=["valid account", "default credential", "reused password", "shared account", "stolen credential", "session token"],
        ),
        AttackTechnique(
            id="T1566",
            name="Phishing",
            tactics=[AttackTactic.INITIAL_ACCESS],
            summary="Sending deceptive messages to induce a victim to reveal data or run content.",
            detection_guidance=[
                "Inspect inbound mail for spoofed senders and malicious links or attachments.",
                "Correlate user click events with newly registered domains.",
            ],
            keywords=["phish", "phishing", "spearphish", "malicious link", "lure", "credential harvest"],
        ),
        AttackTechnique(
            id="T1059",
            name="Command and Scripting Interpreter",
            tactics=[AttackTactic.EXECUTION],
            summary="Executing commands or scripts through interpreters such as shells or PowerShell.",
            detection_guidance=[
                "Log and baseline process creation for shells and scripting hosts.",
                "Alert on interpreters spawned by web or application service accounts.",
            ],
            keywords=["command injection", "powershell", "bash", "shell", "script execution", "interpreter", "cmd.exe"],
        ),
        AttackTechnique(
            id="T1203",
            name="Exploitation for Client Execution",
            tactics=[AttackTactic.EXECUTION],
            summary="Abusing a client-application flaw to execute attacker-controlled code.",
            detection_guidance=[
                "Monitor client applications for crashes and unexpected child processes.",
            ],
            keywords=["client-side", "browser exploit", "document exploit", "client execution"],
        ),
        AttackTechnique(
            id="T1136",
            name="Create Account",
            tactics=[AttackTactic.PERSISTENCE],
            summary="Creating an account to maintain access to a system or service.",
            detection_guidance=[
                "Alert on account creation outside approved provisioning workflows.",
            ],
            keywords=["create account", "new account", "rogue account", "account creation", "backdoor account"],
        ),
        AttackTechnique(
            id="T1505",
            name="Server Software Component",
            tactics=[AttackTactic.PERSISTENCE],
            summary="Abusing extensibility of server software (e.g. web shells, modules) to persist.",
            detection_guidance=[
                "Baseline server modules and web roots; alert on new executable content.",
            ],
            keywords=["web shell", "webshell", "server module", "malicious plugin", "backdoor"],
        ),
        AttackTechnique(
            id="T1068",
            name="Exploitation for Privilege Escalation",
            tactics=[AttackTactic.PRIVILEGE_ESCALATION],
            summary="Abusing a software flaw to gain higher-level permissions.",
            detection_guidance=[
                "Monitor for unexpected privilege changes and kernel or service crashes.",
            ],
            keywords=["privilege escalation", "privesc", "kernel exploit", "setuid", "elevation of privilege"],
        ),
        AttackTechnique(
            id="T1548",
            name="Abuse Elevation Control Mechanism",
            tactics=[AttackTactic.PRIVILEGE_ESCALATION, AttackTactic.DEFENSE_EVASION],
            summary="Circumventing mechanisms that gate elevated privileges (sudo, UAC, setuid).",
            detection_guidance=[
                "Audit sudo and UAC bypass patterns and unexpected elevation prompts.",
            ],
            keywords=["sudo", "uac bypass", "elevation control", "setuid abuse", "bypass elevation"],
        ),
        AttackTechnique(
            id="T1027",
            name="Obfuscated Files or Information",
            tactics=[AttackTactic.DEFENSE_EVASION],
            summary="Making files or activity harder to detect or analyze through obfuscation.",
            detection_guidance=[
                "Flag heavily encoded or packed payloads and unusual entropy in artifacts.",
            ],
            keywords=["obfuscation", "encoded payload", "base64 payload", "packed", "encryption to evade"],
        ),
        AttackTechnique(
            id="T1070",
            name="Indicator Removal",
            tactics=[AttackTactic.DEFENSE_EVASION],
            summary="Deleting or altering logs and artifacts to hide activity.",
            detection_guidance=[
                "Alert on log clearing events and gaps in expected telemetry.",
            ],
            keywords=["log deletion", "clear logs", "indicator removal", "wipe logs", "timestomp"],
        ),
        AttackTechnique(
            id="T1110",
            name="Brute Force",
            tactics=[AttackTactic.CREDENTIAL_ACCESS],
            summary="Guessing credentials through systematic or password-spray attempts.",
            detection_guidance=[
                "Alert on repeated authentication failures and password-spray patterns.",
                "Enforce and monitor lockout and rate-limit thresholds.",
            ],
            keywords=["brute force", "password spray", "credential stuffing", "login attempts", "no rate limit", "weak password"],
        ),
        AttackTechnique(
            id="T1552",
            name="Unsecured Credentials",
            tactics=[AttackTactic.CREDENTIAL_ACCESS],
            summary="Finding credentials stored insecurely in files, code, or configuration.",
            detection_guidance=[
                "Scan repositories and images for secrets; alert on access to secret stores.",
            ],
            keywords=["hardcoded credential", "secret in code", "exposed api key", "unsecured credential", "plaintext password", "credential in config", "gitleaks"],
        ),
        AttackTechnique(
            id="T1046",
            name="Network Service Discovery",
            tactics=[AttackTactic.DISCOVERY],
            summary="Enumerating services and ports reachable on the network.",
            detection_guidance=[
                "Correlate sweeping connection attempts across hosts and ports.",
            ],
            keywords=["service discovery", "port enumeration", "service enumeration", "open ports", "network discovery"],
        ),
        AttackTechnique(
            id="T1087",
            name="Account Discovery",
            tactics=[AttackTactic.DISCOVERY],
            summary="Enumerating accounts, roles, or group memberships in the environment.",
            detection_guidance=[
                "Watch for bulk directory and user-enumeration queries.",
            ],
            keywords=["account enumeration", "user enumeration", "role enumeration", "directory query", "ldap enumeration"],
        ),
        AttackTechnique(
            id="T1021",
            name="Remote Services",
            tactics=[AttackTactic.LATERAL_MOVEMENT],
            summary="Using remote-access services (SSH, RDP, SMB) to move between systems.",
            detection_guidance=[
                "Baseline expected remote-access paths; alert on new source/destination pairs.",
            ],
            keywords=["lateral movement", "rdp", "ssh pivot", "smb", "remote service", "pivot"],
        ),
        AttackTechnique(
            id="T1213",
            name="Data from Information Repositories",
            tactics=[AttackTactic.COLLECTION],
            summary="Mining repositories (wikis, ticketing, code) for sensitive information.",
            detection_guidance=[
                "Monitor for bulk export or unusual access to knowledge repositories.",
            ],
            keywords=["information repository", "wiki access", "data collection", "bulk export", "confluence", "sharepoint"],
        ),
        AttackTechnique(
            id="T1071",
            name="Application Layer Protocol",
            tactics=[AttackTactic.COMMAND_AND_CONTROL],
            summary="Using standard application protocols (HTTP, DNS) to blend command and control.",
            detection_guidance=[
                "Baseline outbound protocol use; flag beaconing and anomalous destinations.",
            ],
            keywords=["command and control", "c2", "beacon", "dns tunneling", "http c2"],
        ),
        AttackTechnique(
            id="T1041",
            name="Exfiltration Over C2 Channel",
            tactics=[AttackTactic.EXFILTRATION],
            summary="Stealing data over the same channel used for command and control.",
            detection_guidance=[
                "Alert on large or unusual outbound transfers to control infrastructure.",
            ],
            keywords=["exfiltration", "data theft", "data exfil", "exfil over c2", "outbound transfer"],
        ),
        AttackTechnique(
            id="T1499",
            name="Endpoint Denial of Service",
            tactics=[AttackTactic.IMPACT],
            summary="Degrading or denying availability of a service or endpoint.",
            detection_guidance=[
                "Monitor for resource exhaustion, error spikes, and availability drops.",
            ],
            keywords=["denial of service", "dos", "resource exhaustion", "availability", "crash"],
        ),
        AttackTechnique(
            id="T1486",
            name="Data Encrypted for Impact",
            tactics=[AttackTactic.IMPACT],
            summary="Encrypting data to disrupt availability (ransomware-style impact).",
            detection_guidance=[
                "Alert on mass file modification and unexpected encryption activity.",
            ],
            keywords=["ransomware", "data encrypted", "encryption for impact", "mass file encryption"],
        ),
        AttackTechnique(
            id="T1565",
            name="Data Manipulation",
            tactics=[AttackTactic.IMPACT],
            summary="Modifying or corrupting data to influence outcomes or integrity.",
            detection_guidance=[
                "Baseline record integrity; alert on unauthorized modification patterns.",
            ],
            keywords=["data manipulation", "data tampering", "integrity", "record modification", "data corruption"],
        ),
    ]
