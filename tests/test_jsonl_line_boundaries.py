import json

import pytest

from redteam_ai_toolkit.adapters.web import _lines
from redteam_ai_toolkit.importers import import_nuclei_jsonl
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.sweep import _nuclei_findings


@pytest.mark.parametrize("separator", ["\x85", "\u2028", "\u2029"])
def test_nuclei_jsonl_preserves_unicode_line_separators_inside_values(tmp_path, separator):
    path = tmp_path / "nuclei.jsonl"
    rows = [
        {"template-id": "first", "matched-at": f"http://example.test/{separator}panel", "info": {"severity": "high"}},
        {"template-id": "second", "matched-at": "http://example.test/other", "info": {"severity": "low"}},
    ]
    path.write_text("\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n", encoding="utf-8")

    assert _lines(path) == rows
    engagement = Engagement(name="JSONL test", operator="Avery")
    assert import_nuclei_jsonl(engagement, path) == {"discovery_notes_added": 2}
    assert [item.title for item in engagement.attack_surface.discovery_notes] == ["Nuclei first", "Nuclei second"]
    assert [item["id"] for item in _nuclei_findings(path, "example.test:80")] == ["first", "second"]
