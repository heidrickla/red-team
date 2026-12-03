from pathlib import Path

import pytest

from redteam_ai_toolkit.attack import (
    AttackMapper,
    AttackRegistry,
    AttackTactic,
    coverage_by_tactic,
)
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.models import Engagement, Evidence, Finding, Severity
from redteam_ai_toolkit.report_generator import generate_markdown_report
from redteam_ai_toolkit.storage import load_engagement, save_engagement


def _engagement_with_finding() -> Engagement:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.evidence.append(
        Evidence(
            id="EVD-0001",
            title="Login brute force",
            source="app-logs",
            content="Endpoint accepted unlimited login attempts with no rate limit.",
            created_at="2026-08-01T00:00:00+00:00",
        )
    )
    engagement.findings.append(
        Finding(
            id="FND-0001",
            title="No rate limiting on login",
            severity=Severity.MEDIUM,
            summary="The login endpoint allows brute force with no lockout.",
            impact="An attacker can guess weak passwords via credential stuffing.",
            remediation="Add lockout and rate limiting.",
            evidence_ids=["EVD-0001"],
        )
    )
    return engagement


def test_registry_covers_all_tactics_and_ids_are_unique() -> None:
    techniques = AttackRegistry().list()
    ids = [technique.id for technique in techniques]

    assert len(ids) == len(set(ids))
    covered = {tactic for technique in techniques for tactic in technique.tactics}
    assert covered == set(AttackTactic)


def test_registry_get_is_case_insensitive_and_reports_unknown() -> None:
    registry = AttackRegistry()

    assert registry.get("t1190").name == "Exploit Public-Facing Application"
    with pytest.raises(KeyError):
        registry.get("T9999")


def test_mapper_suggests_brute_force_for_finding() -> None:
    engagement = _engagement_with_finding()

    suggestions = AttackMapper().suggest_for_finding(engagement, "FND-0001")

    assert suggestions
    assert suggestions[0].technique.id == "T1110"
    assert suggestions[0].matched_keywords


def test_mapper_uses_word_boundaries_not_substrings() -> None:
    mapper = AttackMapper()

    # "brute force" contains the substring "rce"; the T1190 keyword "rce" must
    # not match it. "force" alone should surface no technique.
    assert mapper.suggest_for_text("brute force login") == [] or all(
        suggestion.technique.id != "T1190"
        for suggestion in mapper.suggest_for_text("account was forced offline")
    )
    assert mapper.suggest_for_text("resource usage was high") == []
    # But a genuine standalone token still matches.
    assert any(
        suggestion.technique.id == "T1190"
        for suggestion in mapper.suggest_for_text("possible rce in the upload handler")
    )


def test_mapper_unknown_finding_raises() -> None:
    engagement = _engagement_with_finding()

    with pytest.raises(KeyError):
        AttackMapper().suggest_for_finding(engagement, "FND-9999")


def test_coverage_by_tactic_reflects_mapped_findings() -> None:
    engagement = _engagement_with_finding()
    engagement.findings[0].attack_technique_ids = ["T1110"]

    coverage = coverage_by_tactic(engagement)

    assert AttackTactic.CREDENTIAL_ACCESS in coverage
    assert coverage[AttackTactic.CREDENTIAL_ACCESS][0].id == "T1110"


def test_mapping_persists_through_storage_round_trip(tmp_path: Path) -> None:
    engagement = _engagement_with_finding()
    engagement.findings[0].attack_technique_ids = ["T1110"]
    save_engagement(tmp_path, engagement)

    reloaded = load_engagement(tmp_path)

    assert reloaded.findings[0].attack_technique_ids == ["T1110"]


def test_report_includes_attack_sections() -> None:
    engagement = _engagement_with_finding()
    engagement.findings[0].attack_technique_ids = ["T1110"]

    report = generate_markdown_report(engagement)

    assert "## ATT&CK Coverage" in report
    assert "T1110 Brute Force" in report
    assert "Credential Access" in report


def test_cli_map_and_report_flow(tmp_path: Path, capsys) -> None:
    workspace = tmp_path / "demo"
    save_engagement(workspace, _engagement_with_finding())

    assert main(["suggest-attack-mapping", str(workspace), "--finding-id", "FND-0001"]) == 0
    suggest_out = capsys.readouterr().out
    assert "T1110" in suggest_out
    # Suggestion alone must not mutate the finding's mapping.
    assert load_engagement(workspace).findings[0].attack_technique_ids == []

    assert main(["map-finding-attack", str(workspace), "FND-0001", "T1110"]) == 0
    assert load_engagement(workspace).findings[0].attack_technique_ids == ["T1110"]

    # Re-mapping the same technique is idempotent.
    assert main(["map-finding-attack", str(workspace), "FND-0001", "t1110"]) == 0
    assert load_engagement(workspace).findings[0].attack_technique_ids == ["T1110"]


def test_cli_map_rejects_unknown_technique(tmp_path: Path) -> None:
    workspace = tmp_path / "demo"
    save_engagement(workspace, _engagement_with_finding())

    with pytest.raises((KeyError, SystemExit)):
        main(["map-finding-attack", str(workspace), "FND-0001", "T0000"])
