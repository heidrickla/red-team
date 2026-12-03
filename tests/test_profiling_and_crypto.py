from pathlib import Path

import pytest

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.crypto import CryptoDomain, CryptoRegistry, CryptoReviewPlanner
from redteam_ai_toolkit.inventory import Asset, AssetType, DiscoveryNote, Endpoint
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.profiling import LabTargetProfiler
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.web import handle_chat_message


def test_lab_target_profiler_accepts_ip_and_returns_safe_plan() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")

    profile = LabTargetProfiler().profile(engagement, "203.0.113.5")

    assert profile.ip_address == "203.0.113.5"
    assert profile.discovery_steps
    assert any("Canary file" in item for item in profile.impact_simulations)


def test_lab_target_profiler_rejects_invalid_ip() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")

    with pytest.raises(ValueError):
        LabTargetProfiler().profile(engagement, "not-an-ip")


def test_crypto_registry_contains_core_domains() -> None:
    domains = {check.domain for check in CryptoRegistry().list()}

    assert {
        CryptoDomain.TLS,
        CryptoDomain.PASSWORD_STORAGE,
        CryptoDomain.KEY_MANAGEMENT,
        CryptoDomain.JWT,
        CryptoDomain.RANDOMNESS,
        CryptoDomain.ENCRYPTION_AT_REST,
    }.issubset(domains)


def test_crypto_review_planner_uses_learned_context() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.attack_surface.assets.append(
        Asset(
            id="AST-0001",
            name="Project Portal",
            asset_type=AssetType.WEB_APP,
            endpoints=[Endpoint(path="/api/session", method="POST")],
        )
    )
    engagement.attack_surface.discovery_notes.append(
        DiscoveryNote(
            id="DSC-0001",
            title="Token expiry behavior unclear",
            detail="Session token remained valid during the observed lab window.",
        )
    )

    plan = CryptoReviewPlanner().plan(engagement, objective="jwt tokens")

    assert any("Project Portal" in item for item in plan.learned_context)
    assert any(check.domain is CryptoDomain.JWT for check in plan.checks)


def test_cli_profile_and_crypto_review_audit(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    main(["profile-target", str(tmp_path), "203.0.113.5"])
    main(["generate-crypto-review", str(tmp_path), "--objective", "tls"])
    engagement = load_engagement(tmp_path)

    assert engagement.audit_log[-2]["action"] == "profile-target"
    assert engagement.audit_log[-1]["action"] == "generate-crypto-review"


def test_chat_profile_target_and_crypto_review(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    profile_response = handle_chat_message(tmp_path, "/profile-target 203.0.113.5")
    crypto_response = handle_chat_message(tmp_path, "/crypto-review password storage")

    assert profile_response.mode == "target-profile"
    assert crypto_response.mode == "crypto-review"
    assert crypto_response.next_steps
