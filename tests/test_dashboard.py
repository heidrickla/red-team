from pathlib import Path

from redteam_ai_toolkit.models import Engagement, Evidence, Finding, Severity
from redteam_ai_toolkit.report_generator import dashboard_coverage
from redteam_ai_toolkit.storage import save_engagement
from redteam_ai_toolkit.web import engagement_payload


def _engagement_with_data() -> Engagement:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.evidence.append(
        Evidence(
            id="EVD-0001",
            title="IDOR on project",
            source="proxy",
            content="Viewer read another tenant's project.",
            created_at="2026-08-01T09:00:00+00:00",
            tags=["authz", "web"],
        )
    )
    engagement.findings.append(
        Finding(
            id="FND-0001",
            title="Broken access control",
            severity=Severity.HIGH,
            summary="Viewer can read another user's project.",
            impact="Cross-tenant exposure.",
            remediation="Enforce server-side authorization.",
            evidence_ids=["EVD-0001"],
            attack_technique_ids=["T1078"],
            owasp_category_ids=["A01:2021"],
            cis_control_ids=["CIS-06"],
        )
    )
    engagement.audit_log.append(
        {
            "action": "draft-finding",
            "actor": "Avery",
            "timestamp": "2026-08-01T09:05:00+00:00",
            "details": {"finding_id": "FND-0001"},
        }
    )
    return engagement


# --- backend: dashboard_coverage ---------------------------------------------


def test_dashboard_coverage_shape_and_denominators() -> None:
    coverage = dashboard_coverage(_engagement_with_data())

    assert set(coverage) == {"attack", "owasp", "cis"}
    assert coverage["owasp"]["total"] == 10
    assert coverage["cis"]["total"] == 18
    assert coverage["attack"]["total"] >= 24
    assert coverage["owasp"]["covered"] == 1
    assert coverage["cis"]["covered"] == 1
    assert coverage["attack"]["covered"] == 1


def test_dashboard_coverage_resolves_labels_matching_registries() -> None:
    coverage = dashboard_coverage(_engagement_with_data())

    owasp_labels = {(c["id"], c["name"]) for c in coverage["owasp"]["categories"]}
    assert ("A01:2021", "Broken Access Control") in owasp_labels
    cis_labels = {(c["id"], c["name"]) for c in coverage["cis"]["controls"]}
    assert ("CIS-06", "Access Control Management") in cis_labels
    tactic_ids = {t["id"] for t in coverage["attack"]["tactics"]}
    assert "TA0001" in tactic_ids  # T1078 Valid Accounts covers Initial Access


def test_dashboard_coverage_empty_engagement_is_total_and_zeroed() -> None:
    coverage = dashboard_coverage(Engagement(name="Empty", operator="Avery"))

    assert coverage["attack"]["tactics"] == []
    assert coverage["attack"]["covered"] == 0
    assert coverage["owasp"]["covered"] == 0
    assert coverage["cis"]["covered"] == 0
    # Denominators are the registry universe, not zero.
    assert coverage["owasp"]["total"] == 10
    assert coverage["cis"]["total"] == 18


# --- endpoint payload --------------------------------------------------------


def test_engagement_payload_includes_coverage_key(tmp_path: Path) -> None:
    save_engagement(tmp_path, _engagement_with_data())

    payload = engagement_payload(tmp_path)

    assert "coverage" in payload
    assert set(payload["coverage"]) == {"attack", "owasp", "cis"}
    # The eight documented top-level keys.
    assert {
        "engagement",
        "tools",
        "runbooks",
        "scenarios",
        "crypto_checks",
        "knowledge_graph",
        "attack_paths",
        "coverage",
    } <= set(payload)
