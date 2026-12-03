from pathlib import Path

import pytest

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.models import Engagement, Evidence, Finding, Severity
from redteam_ai_toolkit.owasp import OwaspMapper, OwaspRegistry, coverage
from redteam_ai_toolkit.report_generator import generate_markdown_report
from redteam_ai_toolkit.storage import load_engagement, save_engagement


def _engagement_with_finding() -> Engagement:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.evidence.append(
        Evidence(
            id="EVD-0001",
            title="IDOR on project metadata",
            source="proxy-log",
            content="A viewer performed an insecure direct object reference to read another tenant's project by numeric ID.",
            created_at="2026-08-01T00:00:00+00:00",
        )
    )
    engagement.findings.append(
        Finding(
            id="FND-0001",
            title="Broken access control on project endpoint",
            severity=Severity.HIGH,
            summary="A viewer can read another user's project via IDOR (authorization bypass).",
            impact="Cross-tenant data exposure.",
            remediation="Enforce server-side authorization scoped to the principal.",
            evidence_ids=["EVD-0001"],
        )
    )
    return engagement


def test_registry_has_full_top_ten_with_unique_ids() -> None:
    categories = OwaspRegistry().list()
    ids = [category.id for category in categories]

    assert len(ids) == 10
    assert len(ids) == len(set(ids))
    assert ids[0] == "A01:2021"
    assert ids[-1] == "A10:2021"


def test_registry_get_is_case_insensitive_and_reports_unknown() -> None:
    registry = OwaspRegistry()

    assert registry.get("a01:2021").name == "Broken Access Control"
    with pytest.raises(KeyError):
        registry.get("A99:2021")


def test_mapper_suggests_broken_access_control_for_idor_finding() -> None:
    engagement = _engagement_with_finding()

    suggestions = OwaspMapper().suggest_for_finding(engagement, "FND-0001")

    assert suggestions
    assert suggestions[0].category.id == "A01:2021"
    assert suggestions[0].matched_keywords


def test_mapper_word_boundary_avoids_substring_false_positive() -> None:
    # "assertion" contains "ssrf"? no; but ensure "ssrf" only matches as a token.
    assert OwaspMapper().suggest_for_text("the classifier flagged nothing") == []
    assert any(
        suggestion.category.id == "A10:2021"
        for suggestion in OwaspMapper().suggest_for_text("possible ssrf via url fetch")
    )


def test_coverage_reflects_mapped_findings() -> None:
    engagement = _engagement_with_finding()
    engagement.findings[0].owasp_category_ids = ["A01:2021"]

    covered = coverage(engagement)

    assert [category.id for category in covered] == ["A01:2021"]


def test_mapping_persists_through_storage_round_trip(tmp_path: Path) -> None:
    engagement = _engagement_with_finding()
    engagement.findings[0].owasp_category_ids = ["A01:2021"]
    save_engagement(tmp_path, engagement)

    reloaded = load_engagement(tmp_path)

    assert reloaded.findings[0].owasp_category_ids == ["A01:2021"]


def test_report_includes_owasp_sections() -> None:
    engagement = _engagement_with_finding()
    engagement.findings[0].owasp_category_ids = ["A01:2021"]

    report = generate_markdown_report(engagement)

    assert "## OWASP Top 10 Coverage" in report
    assert "A01:2021 Broken Access Control" in report


def test_cli_suggest_map_and_report_flow(tmp_path: Path, capsys) -> None:
    workspace = tmp_path / "demo"
    save_engagement(workspace, _engagement_with_finding())

    assert main(["suggest-owasp-mapping", str(workspace), "--finding-id", "FND-0001"]) == 0
    assert "A01:2021" in capsys.readouterr().out
    # Suggestion alone must not mutate the finding's mapping.
    assert load_engagement(workspace).findings[0].owasp_category_ids == []

    assert main(["map-finding-owasp", str(workspace), "FND-0001", "A01:2021"]) == 0
    assert load_engagement(workspace).findings[0].owasp_category_ids == ["A01:2021"]

    # Idempotent, case-insensitive re-map.
    assert main(["map-finding-owasp", str(workspace), "FND-0001", "a01:2021"]) == 0
    assert load_engagement(workspace).findings[0].owasp_category_ids == ["A01:2021"]


def test_cli_map_rejects_unknown_category(tmp_path: Path) -> None:
    workspace = tmp_path / "demo"
    save_engagement(workspace, _engagement_with_finding())

    with pytest.raises((KeyError, SystemExit)):
        main(["map-finding-owasp", str(workspace), "FND-0001", "A99:2021"])
