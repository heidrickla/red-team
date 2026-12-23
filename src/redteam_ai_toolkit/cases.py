"""Finding cases: one record per real defect, over the several findings that report it.

Two findings can describe the same root cause (the same endpoint, parameter and missing check) and
differ only in how they were found. A case groups them under a unified report so the client reads one
defect once. This ports artex's finding cases to the engagement file, with the same discipline:

* A case never edits or deletes a member finding. Each member keeps its own report, severity, status
  and evidence; the case has a separate report with its own severity and a version for conflict checks.
* Candidate scoring only suggests. A shared vulnerability class, asset or title is not grounds to merge;
  the person or the judge has to name the root cause.
* An unmerged pair is blocked, so nothing re-merges what a person split.
* Every change is an audit event.

All functions work on an ``Engagement`` in memory. The caller loads it under the workspace lock, checks
the admin, and saves it.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from typing import Any

from redteam_ai_toolkit.audit import AuditEvent
from redteam_ai_toolkit.models import Engagement, Finding

MAX_MEMBERS = 50
MAX_REPORT = 60000
_SEVERITY_ORDER = ["Info", "Low", "Medium", "High", "Critical"]
_REVIEW_OUTCOMES = {"supported", "inconclusive", "contradicted"}
# Remediation and retests move these after a review; they do not change what the finding claims.
_REMEDIATION_FIELDS = {"status", "retest_notes", "poc_exchange_id", "control_exchange_id", "poc_marker"}
_HOST = re.compile(r"(?:https?://)?((?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9-]+\.)+[a-z]{2,})(?::\d+)?", re.IGNORECASE)


@dataclass
class CaseEvidenceReview:
    outcome: str
    summary: str
    evidence_ids: list[str]
    reviewer: str
    reviewed_at: str
    context: str

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> "CaseEvidenceReview":
        return cls(
            outcome=str(raw.get("outcome", "")), summary=str(raw.get("summary", "")),
            evidence_ids=list(raw.get("evidence_ids", [])), reviewer=str(raw.get("reviewer", "")),
            reviewed_at=str(raw.get("reviewed_at", "")), context=str(raw.get("context", "")),
        )


@dataclass
class FindingCase:
    id: str
    title: str
    reason: str
    member_ids: list[str]
    severity: str = ""
    severity_reason: str = ""
    report: str = ""
    version: int = 1
    report_version: int = 0
    created_at: str = ""
    evidence_review: CaseEvidenceReview | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "reason": self.reason, "member_ids": list(self.member_ids),
            "severity": self.severity, "severity_reason": self.severity_reason, "report": self.report,
            "version": self.version, "report_version": self.report_version, "created_at": self.created_at,
            "needs_report": self.report_version == 0,
            "evidence_review": asdict(self.evidence_review) if self.evidence_review else None,
        }

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> "FindingCase":
        review = raw.get("evidence_review")
        return cls(
            id=str(raw["id"]), title=str(raw.get("title", "")), reason=str(raw.get("reason", "")),
            member_ids=[str(item) for item in raw.get("member_ids", [])], severity=str(raw.get("severity", "")),
            severity_reason=str(raw.get("severity_reason", "")), report=str(raw.get("report", "")),
            version=int(raw.get("version", 1)), report_version=int(raw.get("report_version", 0)),
            created_at=str(raw.get("created_at", "")),
            evidence_review=CaseEvidenceReview.from_json(review) if isinstance(review, dict) else None,
        )


@dataclass
class CaseBlock:
    """A pair a person split. ``left`` sorts before ``right`` so the pair has one spelling."""

    left: str
    right: str
    reason: str = ""

    def to_json(self) -> dict[str, str]:
        return {"left": self.left, "right": self.right, "reason": self.reason}

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> "CaseBlock":
        return cls(str(raw["left"]), str(raw["right"]), str(raw.get("reason", "")))


def _pair(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a <= b else (b, a)


def _find(engagement: Engagement, finding_id: str) -> Finding:
    for item in engagement.findings:
        if item.id == finding_id:
            return item
    raise ValueError(f"No finding {finding_id}.")


def case_of(engagement: Engagement, finding_id: str) -> FindingCase | None:
    return next((case for case in engagement.finding_cases if finding_id in case.member_ids), None)


def get_case(engagement: Engagement, case_id: str) -> FindingCase:
    for case in engagement.finding_cases:
        if case.id == case_id:
            return case
    raise ValueError(f"No case {case_id}.")


def is_blocked(engagement: Engagement, a: str, b: str) -> bool:
    left, right = _pair(a, b)
    return any(block.left == left and block.right == right for block in engagement.case_blocks)


def finding_assets(engagement: Engagement, finding: Finding) -> set[str]:
    """The hosts a finding concerns: the ones it names, plus any host written in its linked evidence."""
    assets = {item.casefold() for item in finding.asset_ids}
    by_id = {item.id: item for item in engagement.evidence}
    for evidence_id in finding.evidence_ids:
        record = by_id.get(evidence_id)
        if record is not None:
            assets.update(match.group(1).casefold() for match in _HOST.finditer(f"{record.title} {record.content[:20000]}"))
    return assets


def candidates(engagement: Engagement, finding_id: str, *, page: int = 1, size: int = 20) -> dict[str, Any]:
    """Findings that might report the same defect, best first. A hint only; it never merges anything.

    A class match and an asset overlap score 2 each, the same title 1, and a class match together with an
    asset overlap 3 more (the strong tier). Different severities can still be duplicates, so severity is
    not compared. Pairs a person split are left out.
    """
    base = _find(engagement, finding_id)
    base_assets = finding_assets(engagement, base)
    base_class, base_title = base.vuln_class.strip().casefold(), base.title.strip().casefold()
    out = []
    for other in engagement.findings:
        if other.id == finding_id or is_blocked(engagement, finding_id, other.id):
            continue
        class_hit = bool(base_class) and other.vuln_class.strip().casefold() == base_class
        asset_hit = bool(base_assets & finding_assets(engagement, other))
        name_hit = bool(base_title) and other.title.strip().casefold() == base_title
        if not (class_hit or asset_hit or name_hit):
            continue
        reasons = [text for hit, text in ((class_hit, "same vulnerability class"), (asset_hit, "asset overlap"),
                                          (name_hit, "same title")) if hit]
        score = 2 * class_hit + 2 * asset_hit + name_hit + (3 if class_hit and asset_hit else 0)
        case = case_of(engagement, other.id)
        out.append({
            "finding_id": other.id, "title": other.title, "severity": other.severity.value,
            "vuln_class": other.vuln_class, "summary": other.summary[:400], "score": score,
            "tier": "strong" if class_hit and asset_hit else "weak", "hit_reasons": reasons,
            "case_id": case.id if case else "",
        })
    out.sort(key=lambda item: (-item["score"], item["finding_id"]))
    size = max(1, min(size, 100))
    start = (max(page, 1) - 1) * size
    return {"finding_id": finding_id, "total": len(out), "strong": sum(item["tier"] == "strong" for item in out),
            "candidates": out[start:start + size]}


def _next_id(engagement: Engagement) -> str:
    numbers = [int(item.id.rsplit("-", 1)[-1]) for item in engagement.finding_cases if item.id.rsplit("-", 1)[-1].isdigit()]
    return f"CASE-{(max(numbers, default=0) + 1):04d}"


def _highest(engagement: Engagement, ids: list[str]) -> str:
    levels = [_find(engagement, item).severity.value for item in ids]
    return max(levels, key=_SEVERITY_ORDER.index)


def _audit(engagement: Engagement, actor: str, action: str, **detail: Any) -> None:
    engagement.audit_log.append(AuditEvent.create(action, actor, **detail).to_json())


def merge(engagement: Engagement, finding_ids: list[str], title: str, reason: str, *, actor: str,
          at: str = "") -> FindingCase:
    """Group findings into one case. Members already in a case bring that whole case along.

    Raises if fewer than two distinct findings result, if any pair among the named findings was split by a
    person, or if the reason is empty: the reason is where the root cause is written down.
    """
    ids = list(dict.fromkeys(str(item).strip() for item in finding_ids))
    if len(ids) < 2:
        raise ValueError("A case needs at least two different findings.")
    if not reason.strip():
        raise ValueError("Say what root cause the findings share.")
    for item in ids:
        _find(engagement, item)
    for index, left in enumerate(ids):
        for right in ids[index + 1:]:
            if is_blocked(engagement, left, right):
                raise ValueError(f"{left} and {right} were split before; they cannot be merged again.")
    existing = []
    for item in ids:
        case = case_of(engagement, item)
        if case is not None and case not in existing:
            existing.append(case)
    members = list(dict.fromkeys([m for case in existing for m in case.member_ids] + ids))
    if len(members) > MAX_MEMBERS:
        raise ValueError(f"A case holds at most {MAX_MEMBERS} findings.")
    target = existing[0] if existing else None
    if target is None:
        target = FindingCase(id=_next_id(engagement), title=title.strip() or _find(engagement, ids[0]).title,
                             reason=reason.strip(), member_ids=members, created_at=at)
        engagement.finding_cases.append(target)
    else:
        target.member_ids = members
        target.version += 1
        if title.strip():
            target.title = title.strip()
        target.reason = reason.strip()
        for other in existing[1:]:
            engagement.finding_cases.remove(other)
    if target.report_version == 0:
        target.severity = _highest(engagement, members)
        target.severity_reason = "The highest member severity, until the unified report assesses the verified impact."
    _audit(engagement, actor, "case-merge", case_id=target.id, finding_ids=members, reason=reason.strip()[:300])
    return target


def unmerge(engagement: Engagement, case_id: str, finding_id: str, reason: str, *, actor: str) -> FindingCase | None:
    """Take one finding out of a case and block it from re-merging with the members it left.

    A case left with fewer than two members is dissolved (returns None). The finding itself is untouched.
    """
    case = get_case(engagement, case_id)
    if finding_id not in case.member_ids:
        raise ValueError(f"{finding_id} is not in {case_id}.")
    remaining = [item for item in case.member_ids if item != finding_id]
    for other in remaining:
        left, right = _pair(finding_id, other)
        if not is_blocked(engagement, finding_id, other):
            engagement.case_blocks.append(CaseBlock(left, right, reason.strip()[:300]))
    _audit(engagement, actor, "case-unmerge", case_id=case_id, finding_id=finding_id, reason=reason.strip()[:300])
    if len(remaining) < 2:
        engagement.finding_cases.remove(case)
        _audit(engagement, actor, "case-dissolved", case_id=case_id)
        return None
    case.member_ids = remaining
    case.version += 1
    return case


def update_report(engagement: Engagement, case_id: str, *, report: str, severity: str, severity_reason: str,
                  expected_version: int, actor: str) -> FindingCase:
    """Write the unified report. Refused when the case changed since it was read (version) or is incomplete."""
    case = get_case(engagement, case_id)
    if expected_version != case.version:
        raise ValueError(f"{case_id} changed (now version {case.version}); read it again before saving.")
    if severity not in _SEVERITY_ORDER:
        raise ValueError("Severity is Info, Low, Medium, High or Critical.")
    if not report.strip() or not severity_reason.strip():
        raise ValueError("The report and the severity reason cannot be empty.")
    if len(report) > MAX_REPORT:
        raise ValueError(f"A report may be at most {MAX_REPORT} characters.")
    case.report, case.severity, case.severity_reason = report, severity, severity_reason.strip()
    case.version += 1
    case.report_version = case.version
    _audit(engagement, actor, "case-report", case_id=case_id, severity=severity)
    return case


def evidence_review_context(engagement: Engagement, case: FindingCase) -> dict[str, Any]:
    """Bind a review to the claims and source records the reviewer saw."""
    member_ids = set(case.member_ids)
    members = sorted((item for item in engagement.findings if item.id in member_ids), key=lambda item: item.id)
    linked_ids = {evidence_id for item in members for evidence_id in item.evidence_ids}
    evidence = sorted((item for item in engagement.evidence if item.id in linked_ids), key=lambda item: item.id)
    subject = [
        case.title, case.reason, case.severity, case.severity_reason, case.report, sorted(member_ids),
        [{key: value for key, value in item.to_json().items() if key not in _REMEDIATION_FIELDS} for item in members],
        [item.to_json() for item in evidence],
    ]
    context = hashlib.sha256(json.dumps(subject, sort_keys=True).encode()).hexdigest()
    return {
        "context": context,
        "current": case.evidence_review is not None and case.evidence_review.context == context,
        "evidence": [{"id": item.id, "title": item.title} for item in evidence],
    }


def record_evidence_review(
    engagement: Engagement, case_id: str, *, outcome: str, summary: str, evidence_ids: list[str],
    context: str, expected_version: int, actor: str, at: str,
) -> FindingCase:
    case = get_case(engagement, case_id)
    current = evidence_review_context(engagement, case)
    if expected_version != case.version or context != current["context"]:
        raise ValueError(f"{case_id} or its evidence changed. Refresh the case before saving the review.")
    if outcome not in _REVIEW_OUTCOMES:
        raise ValueError("Choose a supported, inconclusive or contradicted outcome.")
    summary = summary.strip()
    if not 1 <= len(summary) <= 4000:
        raise ValueError("Describe what the evidence establishes in 1 to 4000 characters.")
    available = {item["id"] for item in current["evidence"]}
    if not isinstance(evidence_ids, list) or any(
        not isinstance(item, str) or item not in available for item in evidence_ids
    ):
        raise ValueError("Use only saved evidence linked to this case.")
    if not evidence_ids and outcome != "inconclusive":
        raise ValueError("Select linked evidence to support this outcome.")
    case.evidence_review = CaseEvidenceReview(outcome, summary, list(dict.fromkeys(evidence_ids)), actor, at, context)
    case.version += 1
    _audit(engagement, actor, "case-evidence-review", case_id=case_id, outcome=outcome, severity=case.severity)
    return case


def distinct_defects(engagement: Engagement) -> dict[str, int]:
    """Counts a client cares about: reports as written, and defects after grouping."""
    cased = {member for case in engagement.finding_cases for member in case.member_ids}
    alone = [item for item in engagement.findings if item.id not in cased]
    return {"reports": len(engagement.findings), "defects": len(alone) + len(engagement.finding_cases),
            "cases": len(engagement.finding_cases)}


__all__ = [
    "CaseBlock", "FindingCase", "candidates", "case_of", "distinct_defects", "get_case", "is_blocked",
    "evidence_review_context", "merge", "record_evidence_review", "unmerge", "update_report",
]
