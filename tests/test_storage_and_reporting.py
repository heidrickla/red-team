from pathlib import Path

from redteam_ai_toolkit.audit import utc_now
from redteam_ai_toolkit.models import Engagement, Evidence, Severity
from redteam_ai_toolkit.reporting import draft_finding
from redteam_ai_toolkit.storage import load_engagement, save_engagement


def test_round_trips_engagement(tmp_path: Path) -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.evidence.append(
        Evidence(
            id=engagement.next_evidence_id(),
            title="TLS observation",
            source="manual",
            content="The lab service presents a default certificate.",
            created_at=utc_now(),
        )
    )

    save_engagement(tmp_path, engagement)
    loaded = load_engagement(tmp_path)

    assert loaded.name == "Demo Lab"
    assert loaded.evidence[0].id == "EVD-0001"


def test_drafts_finding_from_evidence() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.evidence.append(
        Evidence(
            id="EVD-0001",
            title="Default certificate",
            source="manual",
            content="The lab service presents a default certificate.",
            created_at=utc_now(),
        )
    )

    finding = draft_finding(
        engagement,
        title="Default certificate exposed",
        severity=Severity.LOW,
        evidence_ids=["EVD-0001"],
    )

    assert finding.id == "FND-0001"
    assert finding.severity is Severity.LOW
    assert finding.evidence_ids == ["EVD-0001"]
