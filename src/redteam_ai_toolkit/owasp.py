from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from redteam_ai_toolkit.matching import matched_keywords
from redteam_ai_toolkit.models import Engagement


@dataclass(frozen=True)
class OwaspCategory:
    id: str
    name: str
    summary: str
    verification_questions: list[str]
    remediation: list[str]
    keywords: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    def label(self) -> str:
        return f"{self.id} {self.name}"


@dataclass(frozen=True)
class OwaspMappingSuggestion:
    category: OwaspCategory
    score: int
    matched_keywords: list[str]

    def to_json(self) -> dict[str, Any]:
        return {
            "category": self.category.to_json(),
            "score": self.score,
            "matched_keywords": self.matched_keywords,
        }


class OwaspRegistry:
    def __init__(self, categories: list[OwaspCategory] | None = None) -> None:
        self._categories = {
            category.id: category for category in categories or default_owasp_categories()
        }

    def list(self) -> list[OwaspCategory]:
        return sorted(self._categories.values(), key=lambda item: item.id)

    def get(self, category_id: str) -> OwaspCategory:
        key = _normalize_id(category_id)
        try:
            return self._categories[key]
        except KeyError as exc:
            available = ", ".join(sorted(self._categories))
            raise KeyError(
                f"Unknown OWASP category '{category_id}'. Available categories: {available}"
            ) from exc

    def contains(self, category_id: str) -> bool:
        return _normalize_id(category_id) in self._categories


class OwaspMapper:
    """Suggest OWASP Top 10 categories for reviewed evidence and findings.

    Suggestions are heuristic keyword matches that *support* an analyst's
    reporting decision. They are never applied automatically; an operator
    confirms a mapping explicitly.
    """

    def __init__(self, registry: OwaspRegistry | None = None) -> None:
        self.registry = registry or OwaspRegistry()

    def suggest_for_text(self, text: str, limit: int = 5) -> list[OwaspMappingSuggestion]:
        suggestions: list[OwaspMappingSuggestion] = []
        for category in self.registry.list():
            matched = matched_keywords(category.keywords, text)
            if matched:
                suggestions.append(
                    OwaspMappingSuggestion(
                        category=category,
                        score=len(matched),
                        matched_keywords=matched,
                    )
                )
        suggestions.sort(key=lambda item: (-item.score, item.category.id))
        return suggestions[:limit]

    def suggest_for_finding(
        self, engagement: Engagement, finding_id: str, limit: int = 5
    ) -> list[OwaspMappingSuggestion]:
        return self.suggest_for_text(self._finding_corpus(engagement, finding_id), limit=limit)

    def _finding_corpus(self, engagement: Engagement, finding_id: str) -> str:
        finding = next((item for item in engagement.findings if item.id == finding_id), None)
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


def coverage(
    engagement: Engagement, registry: OwaspRegistry | None = None
) -> list[OwaspCategory]:
    """The distinct OWASP categories already linked to findings, in id order."""

    registry = registry or OwaspRegistry()
    seen: set[str] = set()
    categories: list[OwaspCategory] = []
    for finding in engagement.findings:
        for category_id in finding.owasp_category_ids:
            key = _normalize_id(category_id)
            if key in seen or not registry.contains(category_id):
                continue
            seen.add(key)
            categories.append(registry.get(category_id))
    return sorted(categories, key=lambda item: item.id)


def _normalize_id(category_id: str) -> str:
    return category_id.strip().upper()


def default_owasp_categories() -> list[OwaspCategory]:
    return [
        OwaspCategory(
            id="A01:2021",
            name="Broken Access Control",
            summary="Users can act outside their intended permissions (IDOR, missing authz, privilege escalation).",
            verification_questions=[
                "Is every object access checked against the acting user's authorization server-side?",
                "Can a lower-privileged persona reach another tenant's or user's resource by ID?",
                "Are administrative functions protected by more than UI hiding?",
            ],
            remediation=[
                "Enforce deny-by-default authorization on every request server-side.",
                "Scope every object query to the authenticated principal.",
                "Cover access-control boundaries with automated tests.",
            ],
            keywords=[
                "access control",
                "broken access control",
                "idor",
                "authorization bypass",
                "authorisation bypass",
                "privilege escalation",
                "insecure direct object reference",
                "horizontal privilege",
                "vertical privilege",
                "forced browsing",
                "tenant isolation",
                "missing authorization",
            ],
        ),
        OwaspCategory(
            id="A02:2021",
            name="Cryptographic Failures",
            summary="Sensitive data is exposed through weak or missing cryptography in transit or at rest.",
            verification_questions=[
                "Is sensitive data encrypted in transit and at rest with modern algorithms?",
                "Are passwords stored with a purpose-built slow hash and per-credential salt?",
                "Are keys and secrets kept out of source and rotated?",
            ],
            remediation=[
                "Use TLS everywhere and modern authenticated encryption at rest.",
                "Hash passwords with Argon2id, bcrypt, or scrypt.",
                "Manage keys and secrets in a vault with rotation.",
            ],
            keywords=[
                "cryptographic failure",
                "weak cipher",
                "weak hash",
                "md5",
                "sha1",
                "plaintext password",
                "cleartext",
                "unencrypted",
                "tls",
                "ssl",
                "certificate",
                "hardcoded key",
                "weak encryption",
            ],
        ),
        OwaspCategory(
            id="A03:2021",
            name="Injection",
            summary="Untrusted input is interpreted as a command or query (SQL, NoSQL, OS, LDAP, XSS).",
            verification_questions=[
                "Is all untrusted input parameterized or safely encoded at the interpreter boundary?",
                "Are ORM/query APIs used instead of string-concatenated queries?",
                "Is output contextually encoded to prevent cross-site scripting?",
            ],
            remediation=[
                "Use parameterized queries and safe APIs.",
                "Validate and encode input by context.",
                "Apply least-privilege database accounts.",
            ],
            keywords=[
                "injection",
                "sql injection",
                "sqli",
                "nosql injection",
                "command injection",
                "os command injection",
                "ldap injection",
                "xss",
                "cross-site scripting",
                "template injection",
                "code injection",
            ],
        ),
        OwaspCategory(
            id="A04:2021",
            name="Insecure Design",
            summary="Missing or ineffective security controls at the design level, not just implementation bugs.",
            verification_questions=[
                "Were threats modeled for this feature and abuse cases considered?",
                "Are there rate limits, quotas, and business-logic safeguards by design?",
                "Does the design segregate trust boundaries appropriately?",
            ],
            remediation=[
                "Threat model critical flows and define security requirements early.",
                "Design in rate limiting, quotas, and business-logic checks.",
                "Use secure design patterns and reference architectures.",
            ],
            keywords=[
                "insecure design",
                "business logic",
                "missing threat model",
                "abuse case",
                "logic flaw",
                "no rate limit",
                "workflow bypass",
            ],
        ),
        OwaspCategory(
            id="A05:2021",
            name="Security Misconfiguration",
            summary="Insecure default, incomplete, or ad-hoc configuration across the stack.",
            verification_questions=[
                "Are default accounts, sample apps, and verbose errors disabled in production?",
                "Are security headers and hardening baselines applied consistently?",
                "Is unused functionality and are open ports removed?",
            ],
            remediation=[
                "Apply a repeatable hardening baseline to every environment.",
                "Disable defaults, samples, and verbose error output.",
                "Set security headers and least-functionality configuration.",
            ],
            keywords=[
                "misconfiguration",
                "security misconfiguration",
                "default credential",
                "default password",
                "verbose error",
                "directory listing",
                "security header",
                "cors misconfiguration",
                "open port",
                "sample application",
                "debug enabled",
            ],
        ),
        OwaspCategory(
            id="A06:2021",
            name="Vulnerable and Outdated Components",
            summary="Use of components with known vulnerabilities or that are unsupported/outdated.",
            verification_questions=[
                "Is there an inventory of components and versions with known-vulnerability tracking?",
                "Are dependencies patched on a defined cadence?",
                "Are unused or unsupported components removed?",
            ],
            remediation=[
                "Maintain an SBOM and monitor for known vulnerabilities.",
                "Patch and upgrade components on a defined cadence.",
                "Remove unused dependencies.",
            ],
            keywords=[
                "outdated component",
                "vulnerable component",
                "known vulnerability",
                "unpatched",
                "end of life",
                "outdated dependency",
                "cve",
                "vulnerable library",
                "outdated library",
            ],
        ),
        OwaspCategory(
            id="A07:2021",
            name="Identification and Authentication Failures",
            summary="Weaknesses in authentication, session management, or credential recovery.",
            verification_questions=[
                "Are brute force and credential stuffing mitigated (lockout, rate limit, MFA)?",
                "Are session identifiers strong, rotated on login, and invalidated on logout?",
                "Is credential recovery resistant to takeover?",
            ],
            remediation=[
                "Enforce MFA and protections against automated credential attacks.",
                "Use strong, rotated session tokens with correct lifecycle.",
                "Harden password and recovery flows.",
            ],
            keywords=[
                "authentication failure",
                "authentication bypass",
                "weak password",
                "brute force",
                "credential stuffing",
                "session fixation",
                "session hijacking",
                "missing mfa",
                "weak session",
                "account takeover",
                "password reset",
            ],
        ),
        OwaspCategory(
            id="A08:2021",
            name="Software and Data Integrity Failures",
            summary="Code and infrastructure that fail to protect against integrity violations (unsigned updates, insecure deserialization, untrusted CI/CD).",
            verification_questions=[
                "Are updates, plugins, and dependencies verified for integrity and signature?",
                "Is untrusted data deserialized without validation?",
                "Is the CI/CD pipeline protected against tampering?",
            ],
            remediation=[
                "Verify signatures and integrity of code and updates.",
                "Avoid insecure deserialization of untrusted data.",
                "Harden and monitor the build/deploy pipeline.",
            ],
            keywords=[
                "integrity failure",
                "insecure deserialization",
                "deserialization",
                "unsigned update",
                "supply chain",
                "ci/cd tampering",
                "unverified update",
                "untrusted deserialization",
            ],
        ),
        OwaspCategory(
            id="A09:2021",
            name="Security Logging and Monitoring Failures",
            summary="Insufficient logging, detection, or alerting to identify and respond to breaches.",
            verification_questions=[
                "Are security-relevant events logged with enough context to investigate?",
                "Are logs protected, retained, and monitored with alerting?",
                "Is there a tested detection and response path for suspicious activity?",
            ],
            remediation=[
                "Log auth, access-control, and input-validation failures with context.",
                "Centralize, protect, and monitor logs with alerting.",
                "Test detection and incident response.",
            ],
            keywords=[
                "logging failure",
                "insufficient logging",
                "no logging",
                "monitoring failure",
                "missing alerting",
                "no audit trail",
                "log tampering",
                "undetected",
            ],
        ),
        OwaspCategory(
            id="A10:2021",
            name="Server-Side Request Forgery (SSRF)",
            summary="The server can be induced to make requests to unintended, attacker-influenced destinations.",
            verification_questions=[
                "Is user-supplied URL/host input validated against an allowlist?",
                "Is access to internal metadata and services blocked from the app tier?",
                "Are redirects and DNS rebinding handled safely?",
            ],
            remediation=[
                "Validate and allowlist outbound request destinations.",
                "Block access to internal metadata endpoints and segment egress.",
                "Disable unused URL schemes and follow-redirect behavior.",
            ],
            keywords=[
                "ssrf",
                "server-side request forgery",
                "server side request forgery",
                "internal metadata",
                "url fetch",
                "outbound request",
                "metadata endpoint",
                "dns rebinding",
            ],
        ),
    ]
