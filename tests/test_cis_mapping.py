from pathlib import Path

import pytest

from redteam_ai_toolkit.cis import CisMapper, CisRegistry, coverage
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.models import Engagement, Evidence, Finding, Severity
from redteam_ai_toolkit.report_generator import generate_markdown_report
from redteam_ai_toolkit.storage import load_engagement, save_engagement


def _engagement_with_finding() -> Engagement:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.evidence.append(
        Evidence(
            id="EVD-0001",
            title="Unpatched component",
            source="scanner",
            content="The host runs an outdated component with a known vulnerability (unpatched, missing patch).",
            created_at="2026-08-01T00:00:00+00:00",
        )
    )
    engagement.findings.append(
        Finding(
            id="FND-0001",
            title="Known vulnerability in outdated component",
            severity=Severity.HIGH,
            summary="An unpatched component exposes a known vulnerability.",
            impact="Exploitable remotely.",
            remediation="Patch on a risk-prioritized schedule.",
            evidence_ids=["EVD-0001"],
        )
    )
    return engagement


def test_registry_has_eighteen_controls_with_unique_ids() -> None:
    controls = CisRegistry().list()
    ids = [control.id for control in controls]

    assert len(ids) == 18
    assert len(ids) == len(set(ids))
    assert ids[0] == "CIS-01"
    assert ids[-1] == "CIS-18"


def test_registry_get_is_case_insensitive_and_reports_unknown() -> None:
    registry = CisRegistry()

    assert registry.get("cis-07").name == "Continuous Vulnerability Management"
    with pytest.raises(KeyError):
        registry.get("CIS-99")


def test_mapper_suggests_vulnerability_management_for_unpatched_finding() -> None:
    engagement = _engagement_with_finding()

    suggestions = CisMapper().suggest_for_finding(engagement, "FND-0001")

    assert suggestions
    assert any(suggestion.control.id == "CIS-07" for suggestion in suggestions)


def test_coverage_reflects_mapped_findings() -> None:
    engagement = _engagement_with_finding()
    engagement.findings[0].cis_control_ids = ["CIS-07"]

    covered = coverage(engagement)

    assert [control.id for control in covered] == ["CIS-07"]


def test_mapping_persists_through_storage_round_trip(tmp_path: Path) -> None:
    engagement = _engagement_with_finding()
    engagement.findings[0].cis_control_ids = ["CIS-07"]
    save_engagement(tmp_path, engagement)

    reloaded = load_engagement(tmp_path)

    assert reloaded.findings[0].cis_control_ids == ["CIS-07"]


def test_report_includes_cis_section() -> None:
    engagement = _engagement_with_finding()
    engagement.findings[0].cis_control_ids = ["CIS-07"]

    report = generate_markdown_report(engagement)

    assert "## CIS Controls Coverage" in report
    assert "CIS-07 Continuous Vulnerability Management" in report


def test_cli_suggest_map_and_report_flow(tmp_path: Path, capsys) -> None:
    workspace = tmp_path / "demo"
    save_engagement(workspace, _engagement_with_finding())

    assert main(["suggest-cis-mapping", str(workspace), "--finding-id", "FND-0001"]) == 0
    assert "CIS-07" in capsys.readouterr().out
    assert load_engagement(workspace).findings[0].cis_control_ids == []

    assert main(["map-finding-cis", str(workspace), "FND-0001", "CIS-07"]) == 0
    assert load_engagement(workspace).findings[0].cis_control_ids == ["CIS-07"]

    assert main(["map-finding-cis", str(workspace), "FND-0001", "cis-07"]) == 0
    assert load_engagement(workspace).findings[0].cis_control_ids == ["CIS-07"]


def test_cli_map_rejects_unknown_control(tmp_path: Path) -> None:
    workspace = tmp_path / "demo"
    save_engagement(workspace, _engagement_with_finding())

    with pytest.raises((KeyError, SystemExit)):
        main(["map-finding-cis", str(workspace), "FND-0001", "CIS-99"])
