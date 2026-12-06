import json

import pytest

from redteam_ai_toolkit import cases
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.mcp_server import create_token, handle, set_enabled
from redteam_ai_toolkit.models import Engagement, Evidence, Finding, FindingStatus, Severity
from redteam_ai_toolkit.storage import engagement_transaction, load_engagement, save_engagement
from redteam_ai_toolkit.web import finding_candidates, finding_case_control


def finding(fid, title="SQL injection in search", severity=Severity.HIGH, vuln_class="sql-injection", assets=None,
            evidence_ids=None):
    return Finding(id=fid, title=title, severity=severity, summary=f"{fid} summary", impact="", remediation="",
                   evidence_ids=evidence_ids or [], vuln_class=vuln_class, asset_ids=assets or [])


@pytest.fixture()
def eng():
    engagement = Engagement("Demo", "analyst")
    engagement.evidence = [Evidence("EV-1", "login probe", "scan", "GET http://app.lab.example/login returned 500", "now"),
                           Evidence("EV-2", "other", "scan", "nothing to see on 10.0.0.9", "now")]
    engagement.findings = [
        finding("F-1", assets=["app.lab.example"]),
        finding("F-2", title="SQLi on search param", severity=Severity.CRITICAL, assets=["APP.lab.example"]),
        finding("F-3", title="Missing HSTS", vuln_class="headers", assets=["app.lab.example"], severity=Severity.LOW),
        finding("F-4", title="Unrelated", vuln_class="xss", assets=["other.example"], evidence_ids=["EV-2"]),
        finding("F-5", title="Another login issue", vuln_class="", assets=[], evidence_ids=["EV-1"]),
    ]
    return engagement


def test_candidates_score_and_tier(eng):
    found = cases.candidates(eng, "F-1")
    by_id = {item["finding_id"]: item for item in found["candidates"]}
    assert by_id["F-2"]["tier"] == "strong" and by_id["F-2"]["score"] == 7
    assert by_id["F-3"]["tier"] == "weak" and by_id["F-3"]["hit_reasons"] == ["asset overlap"]
    assert "F-4" not in by_id
    assert found["candidates"][0]["finding_id"] == "F-2" and found["strong"] == 1


def test_assets_are_read_from_linked_evidence(eng):
    assert "app.lab.example" in cases.finding_assets(eng, eng.findings[4])
    assert {item["finding_id"] for item in cases.candidates(eng, "F-1")["candidates"]} >= {"F-5"}


def test_severity_never_decides_identity(eng):
    assert cases.candidates(eng, "F-1")["candidates"][0]["severity"] == "Critical"


def test_merge_creates_a_case_and_leaves_members_untouched(eng):
    before = [item.to_json() for item in eng.findings]
    case = cases.merge(eng, ["F-1", "F-2"], "Search SQLi", "Same /search q parameter concatenated into a query",
                       actor="analyst", at="t")
    assert case.id == "CASE-0001" and case.member_ids == ["F-1", "F-2"] and case.severity == "Critical"
    assert [item.to_json() for item in eng.findings] == before
    assert case.to_json()["needs_report"] is True
    assert cases.distinct_defects(eng) == {"reports": 5, "defects": 4, "cases": 1}
    assert any(e["action"] == "case-merge" for e in eng.audit_log)


def test_merge_validation(eng):
    with pytest.raises(ValueError, match="at least two"):
        cases.merge(eng, ["F-1", "F-1"], "", "r", actor="a")
    with pytest.raises(ValueError, match="root cause"):
        cases.merge(eng, ["F-1", "F-2"], "", "  ", actor="a")
    with pytest.raises(ValueError, match="No finding"):
        cases.merge(eng, ["F-1", "F-9"], "", "r", actor="a")


def test_merging_into_an_existing_case_and_joining_two_cases(eng):
    first = cases.merge(eng, ["F-1", "F-2"], "A", "r", actor="a")
    again = cases.merge(eng, ["F-2", "F-3"], "", "r2", actor="a")
    assert again is first and first.member_ids == ["F-1", "F-2", "F-3"] and first.version == 2
    second = cases.merge(eng, ["F-4", "F-5"], "B", "r", actor="a")
    joined = cases.merge(eng, ["F-1", "F-4"], "", "same", actor="a")
    assert joined.id == first.id and set(joined.member_ids) == {"F-1", "F-2", "F-3", "F-4", "F-5"}
    assert second not in eng.finding_cases and len(eng.finding_cases) == 1


def test_unmerge_blocks_the_pair_and_dissolves_small_cases(eng):
    cases.merge(eng, ["F-1", "F-2", "F-3"], "A", "r", actor="a")
    left = cases.unmerge(eng, "CASE-0001", "F-3", "different code path", actor="a")
    assert left.member_ids == ["F-1", "F-2"]
    assert cases.is_blocked(eng, "F-3", "F-1") and cases.is_blocked(eng, "F-2", "F-3")
    assert "F-3" not in {item["finding_id"] for item in cases.candidates(eng, "F-1")["candidates"]}
    with pytest.raises(ValueError, match="split before"):
        cases.merge(eng, ["F-3", "F-1"], "", "r", actor="a")
    assert cases.unmerge(eng, "CASE-0001", "F-2", "r", actor="a") is None
    assert eng.finding_cases == []
    with pytest.raises(ValueError):
        cases.unmerge(eng, "CASE-0001", "F-1", "r", actor="a")


def test_report_needs_the_current_version_and_complete_fields(eng):
    case = cases.merge(eng, ["F-1", "F-2"], "A", "r", actor="a")
    cases.update_report(eng, case.id, report="# Report", severity="High", severity_reason="verified impact",
                        expected_version=1, actor="a")
    assert case.version == 2 and case.report_version == 2 and case.severity == "High"
    with pytest.raises(ValueError, match="changed"):
        cases.update_report(eng, case.id, report="x", severity="High", severity_reason="r", expected_version=1, actor="a")
    for bad in (dict(report="", severity="High", severity_reason="r"), dict(report="x", severity="Bad", severity_reason="r"),
                dict(report="x", severity="High", severity_reason=" ")):
        with pytest.raises(ValueError):
            cases.update_report(eng, case.id, expected_version=2, actor="a", **bad)


def test_cases_survive_storage(tmp_path, eng):
    cases.merge(eng, ["F-1", "F-2", "F-3"], "A", "r", actor="a")
    cases.unmerge(eng, "CASE-0001", "F-3", "r", actor="a")
    save_engagement(tmp_path, eng)
    again = load_engagement(tmp_path)
    assert again.finding_cases[0].member_ids == ["F-1", "F-2"] and again.case_blocks[0].left == "F-1"
    assert again.findings[0].vuln_class == "sql-injection" and again.findings[0].asset_ids == ["app.lab.example"]


@pytest.fixture()
def ws(tmp_path, eng):
    main(["init-engagement", str(tmp_path / "e"), "--name", "D", "--operator", "analyst"])
    workspace = tmp_path / "e"
    with engagement_transaction(workspace) as live:
        live.evidence, live.findings = eng.evidence, eng.findings
    return workspace


def test_cli_flow(ws, capsys):
    main(["case-candidates", str(ws), "F-1"])
    assert "F-2  strong 7" in capsys.readouterr().out
    assert main(["case-merge", str(ws), "--finding", "F-1", "--finding", "F-2", "--reason", "same /search param"]) == 0
    assert "the unified report still needs writing" in capsys.readouterr().out
    report = ws.parent / "r.md"
    report.write_text("# Report", encoding="utf-8")
    assert main(["case-report", str(ws), "CASE-0001", "--file", str(report), "--severity", "High",
                 "--severity-reason", "verified", "--version", "1"]) == 0
    main(["case-list", str(ws)])
    out = capsys.readouterr().out
    assert "4 distinct defect(s)" in out and "report needed" not in out
    assert main(["case-unmerge", str(ws), "CASE-0001", "F-1", "--reason", "split"]) == 0
    assert load_engagement(ws).finding_cases == []


def test_cli_draft_finding_records_class_and_assets(ws):
    main(["add-evidence", str(ws), "--title", "t", "--source", "s", "--content", "c"])
    main(["draft-finding", str(ws), "--title", "X", "--severity", "High", "--evidence-id", "EV-0001",
          "--vuln-class", "idor", "--asset", "a.example"])
    drafted = load_engagement(ws).findings[-1]
    assert drafted.vuln_class == "idor" and drafted.asset_ids == ["a.example"]


def test_web_routes_and_admin_gate(ws):
    out = finding_case_control(ws, {"action": "merge", "finding_ids": ["F-1", "F-2"], "reason": "same"})
    assert out["defects"]["defects"] == 4 and out["engagement"]["finding_cases"][0]["id"] == "CASE-0001"
    assert finding_candidates(ws, {"id": ["F-1"]})["candidates"]
    with pytest.raises(ValueError):
        finding_candidates(ws, {})
    with pytest.raises(ValueError):
        finding_case_control(ws, {"action": "bogus"})
    with engagement_transaction(ws) as live:
        live.operator = "intruder"
    with pytest.raises(PermissionError):
        finding_case_control(ws, {"action": "unmerge", "case_id": "CASE-0001", "finding_id": "F-1", "reason": "r"})


def test_mcp_reads_cases_but_has_no_merge_tool(ws):
    set_enabled(ws, True)
    cases_body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    token = create_token(ws, "ctl", "control", 1)[0]

    def rpc(body):
        return handle(ws, method="POST", headers={"host": "h", "authorization": f"Bearer {token}"},
                      body=json.dumps(body).encode(), remote="127.0.0.1").body

    names = {t["name"] for t in rpc(cases_body)["result"]["tools"]}
    assert {"list_finding_cases", "finding_candidates"} <= names and not {"merge_cases", "merge_findings", "unmerge"} & names
    out = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "finding_candidates", "arguments": {"id": "F-1"}}})
    assert json.loads(out["result"]["content"][0]["text"])["strong"] == 1


def test_status_lifecycle_unchanged(eng):
    assert FindingStatus.RETESTED.value == "Retested"
