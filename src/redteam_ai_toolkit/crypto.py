from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from redteam_ai_toolkit.models import Engagement


class CryptoDomain(str, Enum):
    TLS = "tls"
    PASSWORD_STORAGE = "password-storage"
    KEY_MANAGEMENT = "key-management"
    JWT = "jwt"
    RANDOMNESS = "randomness"
    ENCRYPTION_AT_REST = "encryption-at-rest"
    SIGNING = "signing"
    CERTIFICATES = "certificates"
    PROTOCOL_DESIGN = "protocol-design"


@dataclass(frozen=True)
class CryptoCheck:
    name: str
    domain: CryptoDomain
    summary: str
    review_questions: list[str]
    evidence_to_collect: list[str]
    common_pitfalls: list[str]
    hardening_guidance: list[str]
    safe_tests: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["domain"] = self.domain.value
        return data


@dataclass(frozen=True)
class CryptoReviewPlan:
    objective: str
    checks: list[CryptoCheck]
    learned_context: list[str]
    next_steps: list[str]

    def to_json(self) -> dict[str, Any]:
        return {
            "objective": self.objective,
            "checks": [item.to_json() for item in self.checks],
            "learned_context": self.learned_context,
            "next_steps": self.next_steps,
        }


class CryptoRegistry:
    def __init__(self, checks: list[CryptoCheck] | None = None) -> None:
        self._checks = {check.name: check for check in checks or default_crypto_checks()}

    def list(self, domain: CryptoDomain | None = None) -> list[CryptoCheck]:
        checks = sorted(self._checks.values(), key=lambda item: (item.domain.value, item.name))
        if domain is None:
            return checks
        return [check for check in checks if check.domain is domain]

    def get(self, name: str) -> CryptoCheck:
        try:
            return self._checks[name]
        except KeyError as exc:
            available = ", ".join(sorted(self._checks))
            raise KeyError(f"Unknown crypto check '{name}'. Available checks: {available}") from exc


class CryptoReviewPlanner:
    def __init__(self, registry: CryptoRegistry | None = None) -> None:
        self.registry = registry or CryptoRegistry()

    def plan(self, engagement: Engagement, objective: str = "") -> CryptoReviewPlan:
        context = self._learned_context(engagement)
        objective_text = objective.casefold()
        checks = self.registry.list()
        if objective_text:
            checks = [
                check
                for check in checks
                if check.domain.value in objective_text
                or check.name in objective_text
                or any(word in objective_text for word in check.name.split("-"))
            ] or checks
        return CryptoReviewPlan(
            objective=objective or "Review cryptographic design and implementation risk in the lab software.",
            checks=checks[:6],
            learned_context=context,
            next_steps=[
                "Identify where the application uses cryptography versus where the platform provides it.",
                "Collect configuration and code references without copying raw secrets or private keys.",
                "Prioritize password storage, token/session handling, TLS exposure, and key lifecycle.",
                "Turn each validated weakness into a reproducible finding with hardening guidance.",
            ],
        )

    def _learned_context(self, engagement: Engagement) -> list[str]:
        context: list[str] = []
        for asset in engagement.attack_surface.assets:
            if asset.endpoints:
                context.append(f"{asset.name} has {len(asset.endpoints)} recorded endpoints.")
            if asset.services:
                context.append(f"{asset.name} has {len(asset.services)} recorded services.")
        for note in engagement.attack_surface.discovery_notes[:5]:
            context.append(f"Discovery {note.id}: {note.title}")
        return context or ["No crypto-specific inventory context has been recorded yet."]


def default_crypto_checks() -> list[CryptoCheck]:
    return [
        CryptoCheck(
            name="tls-service-posture",
            domain=CryptoDomain.TLS,
            summary="Review TLS versions, certificates, cipher posture, and HTTPS deployment consistency.",
            review_questions=[
                "Are deprecated protocol versions disabled?",
                "Does every sensitive workflow use HTTPS consistently?",
                "Are certificates valid for the lab hostname and lifecycle-managed?",
            ],
            evidence_to_collect=[
                "Protocol/cipher summary from approved scanner output.",
                "Certificate subject, SANs, issuer, validity window, and chain status.",
                "Screenshots or responses showing mixed-content or downgrade issues.",
            ],
            common_pitfalls=[
                "Deprecated TLS versions left enabled.",
                "Self-signed or expired certs treated as acceptable outside a clearly isolated lab.",
                "HTTP endpoints serving sensitive workflows.",
            ],
            hardening_guidance=[
                "Use modern TLS defaults from a maintained platform profile.",
                "Automate certificate renewal and inventory.",
                "Redirect HTTP to HTTPS and enable HSTS where appropriate.",
            ],
            safe_tests=[
                "Run an approved TLS configuration scanner against in-scope lab endpoints.",
                "Record certificate metadata; do not extract private keys.",
            ],
        ),
        CryptoCheck(
            name="password-storage",
            domain=CryptoDomain.PASSWORD_STORAGE,
            summary="Review whether passwords are protected with purpose-built slow hashes and unique salts.",
            review_questions=[
                "Which password hashing algorithm is used?",
                "Are salts unique per credential?",
                "Is the work factor documented and periodically reviewed?",
            ],
            evidence_to_collect=[
                "Code/config reference naming the hashing algorithm.",
                "Sanitized database schema showing hash metadata fields.",
                "Developer note describing migration/re-hash behavior.",
            ],
            common_pitfalls=[
                "Fast hashes such as raw SHA or MD5 for passwords.",
                "Shared/static salts.",
                "Storing reversible passwords.",
            ],
            hardening_guidance=[
                "Use Argon2id, bcrypt, scrypt, or a maintained identity framework default.",
                "Use per-password salts and calibrated work factors.",
                "Plan migrations for legacy hashes.",
            ],
        ),
        CryptoCheck(
            name="key-management",
            domain=CryptoDomain.KEY_MANAGEMENT,
            summary="Review key generation, storage, rotation, access control, and auditability.",
            review_questions=[
                "Where are keys generated and stored?",
                "Who or what can read signing/encryption keys?",
                "What is the rotation and revocation process?",
            ],
            evidence_to_collect=[
                "Secret storage design or configuration reference.",
                "Access policy excerpts with sensitive values redacted.",
                "Rotation procedure or missing-procedure note.",
            ],
            common_pitfalls=[
                "Keys committed to source or bundled into images.",
                "One shared key across environments.",
                "No rotation or incident revocation path.",
            ],
            hardening_guidance=[
                "Store keys in a vault/KMS or platform-managed secret store.",
                "Separate keys by environment and purpose.",
                "Log access and document rotation.",
            ],
        ),
        CryptoCheck(
            name="jwt-and-token-validation",
            domain=CryptoDomain.JWT,
            summary="Review token claims, signing algorithms, validation, expiry, and audience boundaries.",
            review_questions=[
                "Are issuer, audience, expiry, and signature always validated?",
                "Are privileged claims server-derived rather than client-controlled?",
                "How are token revocation and key rotation handled?",
            ],
            evidence_to_collect=[
                "Token validation configuration with secrets redacted.",
                "Claim set examples using lab-only tokens.",
                "Observed expiry and refresh behavior.",
            ],
            common_pitfalls=[
                "Accepting unsigned or wrong-algorithm tokens.",
                "Trusting client-supplied role or tenant claims without server-side checks.",
                "Overly long token lifetimes.",
            ],
            hardening_guidance=[
                "Pin expected algorithms and validate issuer/audience/expiry.",
                "Keep authorization decisions server-side.",
                "Use short-lived access tokens and managed refresh flows.",
            ],
        ),
        CryptoCheck(
            name="randomness-and-identifiers",
            domain=CryptoDomain.RANDOMNESS,
            summary="Review security-sensitive randomness for tokens, reset links, invite codes, and IDs.",
            review_questions=[
                "Which values must be unpredictable?",
                "Are CSPRNG APIs used?",
                "Are tokens long enough and single-use where needed?",
            ],
            evidence_to_collect=[
                "Code/config reference for token generation.",
                "Token length/format observations using lab accounts.",
                "Reset/invite lifecycle behavior.",
            ],
            common_pitfalls=[
                "Using time, counters, or non-crypto PRNGs for secrets.",
                "Tokens that do not expire.",
                "Sequential identifiers used as authorization boundaries.",
            ],
            hardening_guidance=[
                "Use platform CSPRNG APIs.",
                "Set expiration and single-use semantics.",
                "Do not rely on obscurity of object IDs for authorization.",
            ],
        ),
        CryptoCheck(
            name="encryption-at-rest",
            domain=CryptoDomain.ENCRYPTION_AT_REST,
            summary="Review data-at-rest protections and where application-level encryption is actually needed.",
            review_questions=[
                "Which data requires encryption beyond platform storage encryption?",
                "Where are keys stored relative to encrypted data?",
                "How is access audited and recovered?",
            ],
            evidence_to_collect=[
                "Data classification notes.",
                "Storage encryption configuration.",
                "Application encryption design, if used.",
            ],
            common_pitfalls=[
                "Encrypting data while storing keys beside it.",
                "Custom cryptographic constructions.",
                "No plan for key rotation or backup recovery.",
            ],
            hardening_guidance=[
                "Prefer managed platform encryption unless field-level encryption is required.",
                "Use vetted libraries and authenticated encryption modes.",
                "Separate key access from data access.",
            ],
        ),
    ]
