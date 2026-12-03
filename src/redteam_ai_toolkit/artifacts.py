from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from redteam_ai_toolkit.audit import utc_now


@dataclass
class EvidenceArtifact:
    id: str
    title: str
    artifact_type: str
    path: str
    sha256: str = ""
    source: str = "manual"
    linked_evidence_ids: list[str] = field(default_factory=list)
    linked_finding_ids: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now)
    notes: str = ""

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def next_artifact_id(existing_count: int) -> str:
    return f"ART-{existing_count + 1:04d}"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def artifact_from_json(raw: dict[str, Any]) -> EvidenceArtifact:
    return EvidenceArtifact(
        id=raw["id"],
        title=raw["title"],
        artifact_type=raw["artifact_type"],
        path=raw["path"],
        sha256=raw.get("sha256", ""),
        source=raw.get("source", "manual"),
        linked_evidence_ids=list(raw.get("linked_evidence_ids", [])),
        linked_finding_ids=list(raw.get("linked_finding_ids", [])),
        created_at=raw.get("created_at", utc_now()),
        notes=raw.get("notes", ""),
    )
