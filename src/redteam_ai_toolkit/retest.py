"""Retest a finding by replaying the request that proved it, and saying only what the replay supports.

A finding can name the recorded exchange that demonstrated it (``poc_exchange_id``), an optional control
exchange that should keep working whatever the fix (``control_exchange_id``), and an optional text the
response shows when the defect is present (``poc_marker``). A retest sends the proof request again
through the Repeater, so scope, the stop flag, the network switch and the dial guard apply to it exactly
as they do to a hand-built request. Then it compares:

* ``reproduced``: the replay behaves like the original. The same status, and the marker is present or, with
  no marker, the same canonical body.
* ``fixed``: the replay no longer behaves like the original and the control request still behaves like its
  original, so the target is reachable and answering normally and the change is specific to the defect.
* ``inconclusive``: anything else. A refused or blocked replay, a login redirect, an error status, a
  truncated original, no control request, or a control that changed. One miss never proves a fix.

A refused replay (out of scope, network off, engagement stopped) is not a verdict: it raises, and no
record is written. The result is a record with a summary and Markdown evidence, and a snapshot of what the
finding looked like when it was retested. Only a ``fixed`` verdict moves the finding, to ``Retested``; it
never moves a finding backwards, and nothing here edits the finding's report.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from redteam_ai_toolkit.audit import AuditEvent, utc_now
from redteam_ai_toolkit.identity_diff import canonical_body_hash, looks_like_login
from redteam_ai_toolkit.models import Engagement, Finding, FindingStatus
from redteam_ai_toolkit.repeater import RepeaterRequest, send
from redteam_ai_toolkit.traffic import TRUNCATION_MARKER, TrafficStore

VERDICTS = ("reproduced", "fixed", "inconclusive")
_BLOCKED = {401, 403, 407, 429, 502, 503, 504}
MAX_NOTES = 2000


@dataclass
class FindingRetest:
    id: str
    finding_id: str
    verdict: str
    summary: str
    evidence: str
    notes: str = ""
    method: str = "replay"  # replay or manual
    snapshot: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    requested_by: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id, "finding_id": self.finding_id, "verdict": self.verdict, "summary": self.summary,
            "evidence": self.evidence, "notes": self.notes, "method": self.method, "snapshot": self.snapshot,
            "created_at": self.created_at, "requested_by": self.requested_by,
        }

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> "FindingRetest":
        return cls(
            id=str(raw["id"]), finding_id=str(raw["finding_id"]), verdict=str(raw.get("verdict", "inconclusive")),
            summary=str(raw.get("summary", "")), evidence=str(raw.get("evidence", "")), notes=str(raw.get("notes", "")),
            method=str(raw.get("method", "replay")), snapshot=dict(raw.get("snapshot") or {}),
            created_at=str(raw.get("created_at", "")), requested_by=str(raw.get("requested_by", "")),
        )


def _find(engagement: Engagement, finding_id: str) -> Finding:
    for item in engagement.findings:
        if item.id == finding_id:
            return item
    raise ValueError(f"No finding {finding_id}.")


def _next_id(engagement: Engagement) -> str:
    numbers = [int(item.id.rsplit("-", 1)[-1]) for item in engagement.finding_retests if item.id.rsplit("-", 1)[-1].isdigit()]
    return f"RT-{(max(numbers, default=0) + 1):04d}"


def _headers(head: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in head.splitlines()[1:]:
        name, sep, value = line.partition(":")
        if sep and name.strip():
            out.append((name.strip(), value.strip()))
    return out


def _request_from(exchange: dict[str, Any]) -> RepeaterRequest:
    return RepeaterRequest(method=str(exchange["method"]), url=str(exchange["url"]),
                           headers=_headers(str(exchange.get("request_head", ""))),
                           body=str(exchange.get("request_body", "")), timeout=30.0, no_cache=True)


def _truncated(exchange: dict[str, Any]) -> bool:
    return bool(exchange.get("response_truncated") or exchange.get("request_truncated")
                or str(exchange.get("response_body", "")).endswith(TRUNCATION_MARKER))


def behaves_like(original: dict[str, Any], replay: dict[str, Any], marker: str = "") -> bool:
    """True when the replay shows what the original showed: same status, and the marker or the same canonical body."""
    if int(original["status"]) != int(replay["status"]):
        return False
    if marker:
        return marker in str(replay.get("response_body", ""))
    return (canonical_body_hash(str(original.get("content_type", "")), str(original.get("response_body", "")))
            == canonical_body_hash(str(replay.get("content_type", "")), str(replay.get("response_body", ""))))


def _digest(exchange: dict[str, Any]) -> str:
    return hashlib.sha256(str(exchange.get("response_body", "")).encode("utf-8")).hexdigest()[:16]


def _block(title: str, exchange: dict[str, Any]) -> str:
    return (f"- {title}: exchange {exchange.get('id', '')} `{exchange.get('method', '')} {exchange.get('url', '')}` "
            f"returned {exchange.get('status', '')}, body sha256 {_digest(exchange)}")


def decide(finding: Finding, original: dict[str, Any], replay: dict[str, Any], control: tuple[dict[str, Any], dict[str, Any]] | None
           ) -> tuple[str, str]:
    """Return ``(verdict, reason)`` from the original, the replay and the optional (control original, control replay)."""
    if _truncated(original):
        return "inconclusive", "The recorded original was truncated, so the replay cannot be compared faithfully."
    status = int(replay["status"])
    if status in _BLOCKED or looks_like_login(replay):
        return "inconclusive", f"The replay was blocked or bounced to a login (status {status}), so it says nothing about the defect."
    if behaves_like(original, replay, finding.poc_marker):
        return "reproduced", "The replay behaved like the original proof request."
    if control is None:
        return "inconclusive", ("The replay no longer behaves like the original, but no control request is configured, "
                                "so a changed response alone does not prove a fix.")
    control_original, control_replay = control
    if int(control_replay["status"]) in _BLOCKED or looks_like_login(control_replay):
        return "inconclusive", "The control request was blocked, so the target is not answering normally."
    if not behaves_like(control_original, control_replay):
        return "inconclusive", "The control request also changed, so the environment differs from the original."
    return "fixed", "The proof request no longer works and the control request still behaves as before."


def run(workspace: Path, finding_id: str, *, notes: str = "") -> FindingRetest:
    """Replay a finding's proof (and control) request and record the verdict. Raises if the gates refuse a replay."""
    from redteam_ai_toolkit.storage import load_engagement  # storage loads FindingRetest, so import it late

    engagement = load_engagement(workspace)
    finding = _find(engagement, finding_id)
    if not finding.poc_exchange_id:
        raise ValueError(f"{finding_id} names no proof exchange. Record one with the Repeater, then set it on the finding.")
    with TrafficStore(workspace) as store:
        original = store.get(finding.poc_exchange_id)
        control_original = store.get(finding.control_exchange_id) if finding.control_exchange_id else None
    if original is None:
        raise ValueError(f"The proof exchange {finding.poc_exchange_id} is not in the traffic store.")
    if finding.control_exchange_id and control_original is None:
        raise ValueError(f"The control exchange {finding.control_exchange_id} is not in the traffic store.")

    # Replays go through the Repeater, so a refusal (scope, stop, network switch) raises before any record is made.
    sent = send(workspace, engagement, _request_from(original))
    control_sent = send(workspace, engagement, _request_from(control_original)) if control_original else None
    with TrafficStore(workspace) as store:
        replay = store.get(sent["exchange_id"]) or {}
        control_replay = store.get(control_sent["exchange_id"]) if control_sent else None

    control = (control_original, control_replay) if control_original and control_replay else None
    verdict, reason = decide(finding, original, replay, control)
    lines = [f"Retest of {finding.id} by replay ({utc_now()}).", "", f"Verdict: {verdict}. {reason}", "",
             _block("Original proof", original), _block("Replay", replay)]
    if control:
        lines += [_block("Original control", control[0]), _block("Control replay", control[1])]
    if finding.poc_marker:
        lines.append(f"- Marker `{finding.poc_marker}` present in the replay: {finding.poc_marker in str(replay.get('response_body', ''))}")
    record = FindingRetest(
        id="", finding_id=finding.id, verdict=verdict, summary=reason, evidence="\n".join(lines), notes=notes[:MAX_NOTES],
        snapshot={"poc_exchange_id": finding.poc_exchange_id, "control_exchange_id": finding.control_exchange_id,
                  "poc_marker": finding.poc_marker, "status_before": finding.status.value,
                  "replay_exchange_id": sent["exchange_id"],
                  "control_replay_exchange_id": control_sent["exchange_id"] if control_sent else ""},
        created_at=utc_now())
    return _save(workspace, record)


def record_manual(workspace: Path, finding_id: str, verdict: str, summary: str, evidence: str, *, notes: str = "") -> FindingRetest:
    """Save a retest a person did by hand. The verdict and its evidence are theirs; nothing is replayed."""
    if verdict not in VERDICTS:
        raise ValueError("The verdict is reproduced, fixed or inconclusive.")
    if not summary.strip() or not evidence.strip():
        raise ValueError("A retest needs a summary and its evidence.")
    from redteam_ai_toolkit.storage import load_engagement

    finding = _find(load_engagement(workspace), finding_id)
    record = FindingRetest(id="", finding_id=finding_id, verdict=verdict, summary=summary.strip(), evidence=evidence,
                           notes=notes[:MAX_NOTES], method="manual", snapshot={"status_before": finding.status.value},
                           created_at=utc_now())
    return _save(workspace, record)


def set_proof(engagement: Engagement, finding_id: str, *, poc_exchange_id: str | None = None,
              control_exchange_id: str | None = None, poc_marker: str | None = None) -> Finding:
    """Name what a retest replays. ``None`` leaves a field alone; an empty string clears it. Edits the finding in memory."""
    finding = _find(engagement, finding_id)
    if poc_exchange_id is not None:
        finding.poc_exchange_id = poc_exchange_id.strip()
    if control_exchange_id is not None:
        finding.control_exchange_id = control_exchange_id.strip()
    if poc_marker is not None:
        if len(poc_marker) > 500:
            raise ValueError("The marker may be at most 500 characters.")
        finding.poc_marker = poc_marker
    if finding.control_exchange_id and finding.control_exchange_id == finding.poc_exchange_id:
        raise ValueError("The control exchange must differ from the proof exchange.")
    engagement.audit_log.append(AuditEvent.create("finding-proof", engagement.operator, finding_id=finding.id).to_json())
    return finding


def _save(workspace: Path, record: FindingRetest) -> FindingRetest:
    from redteam_ai_toolkit.storage import engagement_transaction

    with engagement_transaction(workspace) as engagement:
        record.id = _next_id(engagement)
        record.requested_by = engagement.operator
        finding = _find(engagement, record.finding_id)
        engagement.finding_retests.append(record)
        moved = False
        if record.verdict == "fixed" and finding.status not in (FindingStatus.RETESTED, FindingStatus.CLOSED):
            finding.status = FindingStatus.RETESTED
            moved = True
        stamp = f"{record.id} ({record.method}): {record.verdict}. {record.summary}"
        finding.retest_notes = f"{finding.retest_notes}\n{stamp}".strip()
        engagement.audit_log.append(AuditEvent.create(
            "finding-retest", engagement.operator, retest_id=record.id, finding_id=finding.id,
            verdict=record.verdict, method=record.method, status_moved=moved).to_json())
    return record


def for_finding(engagement: Engagement, finding_id: str) -> list[FindingRetest]:
    return [item for item in engagement.finding_retests if item.finding_id == finding_id]
