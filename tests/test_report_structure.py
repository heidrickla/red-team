from redteam_ai_toolkit import adapters
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.report_generator import generate_markdown_report
from redteam_ai_toolkit.reporting import group_for, headline_for, level_for


def _run(tool, status="completed", result=None, error="", action="run", host="console", created="2026-11-07T10:00:00"):
    return {"id": tool.replace("-", "")[:8].ljust(32, "0"), "tool": tool, "action": action, "host": host, "status": status,
            "result": result or {}, "error": error, "created_at": created,
            "evidence_id": "EVD-0001" if status == "completed" else ""}


def _runs():
    return [
        _run("tcp-connect", result={"open_ports": 2, "summary": "2 open ports on 1 hosts"}, created="2026-11-07T10:01:00"),
        _run("nuclei", result={"matches": 1, "by_severity": {"critical": 1}}, created="2026-11-07T10:02:00"),
        _run("sslyze", status="failed", error="sslyze exited 2: connection refused", created="2026-11-07T10:03:00"),
    ]


def _section(report, title):
    start = report.index(f"## {title}")
    end = report.find("\n## ", start + 1)
    return report[start:end if end != -1 else None]


def test_four_kinds_land_in_their_sections_in_order():
    report = generate_markdown_report(Engagement(name="Lab", operator="op"), _runs())
    attention = _section(report, "Results Needing Attention")
    assert attention.index("red nuclei") < attention.index("amber tcp-connect")
    assert "sslyze" not in attention
    could_not = _section(report, "Tasks That Could Not Run")
    assert "sslyze run" in could_not and "connection refused" in could_not and "failed" in could_not
    not_run = _section(report, "Tasks Not Run")
    assert "subfinder" in not_run and "nuclei" not in not_run and "sslyze" not in not_run and "tcp-connect" not in not_run
    order = [report.index(f"## {title}") for title in (
        "Results Needing Attention", "Findings", "Tasks Run", "Tasks That Could Not Run", "Tasks Not Run",
        "Attack Surface", "Hardening Themes", "Limitations", "Audit Record")]
    assert order == sorted(order)
    assert report.index("nuclei") < report.index("sslyze") < report.index("subfinder")


def test_tasks_run_lists_group_host_state_colour_and_headline():
    table = _section(generate_markdown_report(Engagement(name="Lab", operator="op"), _runs()), "Tasks Run")
    assert "| Network discovery and port scanning | tcp-connect run | console | completed | amber (attention) | 2 open ports |" in table
    assert "| Web | nuclei run | console | completed | red (serious) |" in table
    assert "sslyze" not in table  # a failed run is listed under Tasks That Could Not Run, not as a task run


def test_report_without_runs_keeps_old_sections_and_says_runs_missing():
    report = generate_markdown_report(Engagement(name="Lab", operator="op"))
    assert "## Tasks Run" not in report and "## Results Needing Attention" not in report
    assert "Tool run records were not supplied" in report and "## Audit Record" in report


def test_level_for_outcome_and_count_fallbacks():
    assert level_for(_run("x", result={"outcome": {"level": "info", "headline": "h"}})) == "info"
    assert level_for(_run("x", result={"outcome": "nonsense"})) == "unavailable"
    assert level_for(_run("x", result={"open_ports": 0})) == "ok"
    assert level_for(_run("x", result={"by_risk": {"Medium": 2}, "alert_count": 2})) == "attention"
    assert level_for(_run("x", result={"by_risk": {"High": 1}})) == "serious"
    assert level_for(_run("x", result={"alert_count": 0, "by_risk": {}})) == "ok"
    assert level_for(_run("x", result={"summary": {"vulnerabilities": {"CRITICAL": 1}}})) == "serious"
    assert level_for(_run("x", result={"summary": {"secrets": 1}})) == "serious"
    assert level_for(_run("x", result={"matches": 0, "by_severity": {}})) == "ok"
    assert level_for(_run("x", result={"unrelated": 1})) == "unavailable"
    assert level_for(_run("x", status="cancelled")) == "unavailable"


def test_level_for_reads_the_adapter_outcome_colour():
    for colour, level in (("green", "ok"), ("amber", "attention"), ("red", "serious"), ("grey", "info")):
        run = _run("x", result={"outcome": {"level": colour, "headline": f"{colour} line"}, "open_ports": 3})
        assert level_for(run) == level, colour  # the outcome wins over the count heuristic
        assert headline_for(run, level) == f"{colour} line"


def test_tasks_run_lists_only_published_runs():
    runs = [
        _run("nmap", result={"outcome": {"level": "red", "headline": "telnet open"}}),
        _run("httpx", status="discarded", error="Discarded before approval."),
        _run("nuclei", status="pending"),
        _run("ffuf", status="approved"),
        _run("naabu", status="running"),
        {**_run("trivy", result={"outcome": {"level": "green", "headline": "clean"}}), "evidence_id": ""},
    ]
    report = generate_markdown_report(Engagement(name="Lab", operator="op"), runs)
    table = _section(report, "Tasks Run")
    assert "nmap run" in table and "telnet open" in table
    for tool in ("httpx", "nuclei", "ffuf", "naabu", "trivy"):
        assert tool not in table, tool
        assert tool in _section(report, "Tasks Not Run"), tool
    assert "httpx" not in _section(report, "Tasks That Could Not Run")
    assert "red nmap run on console: telnet open" in _section(report, "Results Needing Attention")


def test_report_groups_are_the_adapter_groups():
    for tool in adapters.catalog():
        assert group_for(tool.name) == adapters.group(tool.name)["label"], tool.name
    assert group_for("nope") == "Other"
    not_run = _section(generate_markdown_report(Engagement(name="Lab", operator="op"), []), "Tasks Not Run")
    listed = [line.split(":")[0].removeprefix("- ") for line in not_run.splitlines() if line.startswith("- ")]
    assert listed == [label for _, label in adapters.GROUPS]


def test_header_counts_agree_in_number_and_the_title_names_no_environment():
    engagement = Engagement(name="Example lab", operator="op")
    report = generate_markdown_report(engagement, _runs())
    assert report.startswith("# Example lab Security Report\n")
    assert "Lab Report" not in report
    assert "tracks 0 assets, 0 discovery notes, 0 findings, and 0 evidence records." in report
    assert "| Group | Task | Host | State | Color | Headline |" in report
    assert "Colour" not in report


def test_one_of_each_is_singular():
    from redteam_ai_toolkit.models import Evidence, Finding, Severity

    engagement = Engagement(name="Lab", operator="op")
    engagement.findings.append(Finding(id="FND-0001", title="t", severity=Severity.LOW, summary="s", impact="i",
                                       remediation="r", evidence_ids=["EVD-0001"]))
    engagement.evidence.append(Evidence(id="EVD-0001", title="t", source="s", content="c", created_at="2026-11-16T00:00:00"))
    report = generate_markdown_report(engagement)
    assert "1 finding, and 1 evidence record." in report


def test_unrated_runs_print_gray():
    run = _run("syft", result={"outcome": {"level": "grey", "headline": "inventoried"}})
    report = generate_markdown_report(Engagement(name="Lab", operator="op"), [run])
    assert "| gray (info) |" in report and "grey" not in report
