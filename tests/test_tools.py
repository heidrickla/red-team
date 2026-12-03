from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.tools import ToolCategory, ToolPlanner, ToolRegistry


def test_registry_lists_tools_by_category() -> None:
    web_tools = ToolRegistry().list(category=ToolCategory.WEB)

    assert {tool.name for tool in web_tools} >= {
        "nuclei",
        "ffuf",
        "burp-suite",
        "httpx",
        "owasp-zap",
        "openapi-parser",
        "graphql-analyzer",
    }


def test_registry_includes_expanded_lab_tool_belt() -> None:
    tools = {tool.name: tool for tool in ToolRegistry().list()}

    expected = {
        "naabu",
        "httpx",
        "owasp-zap",
        "openapi-parser",
        "trivy",
        "syft",
        "grype",
        "nessus-importer",
        "openvas-importer",
        "testssl",
        "sslyze",
        "zeek-importer",
        "suricata-importer",
        "bloodhound-ce-importer",
        "prowler",
        "gitleaks",
    }

    assert expected <= set(tools)
    assert tools["trivy"].category is ToolCategory.VULNERABILITY
    assert tools["testssl"].category is ToolCategory.CRYPTO
    assert tools["zeek-importer"].category is ToolCategory.TELEMETRY


def test_planner_marks_noisy_tools_with_scope_warning() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")

    plan = ToolPlanner().plan(engagement, "nmap", "Enumerate exposed services")

    assert plan.tool.name == "nmap"
    assert plan.candidate_commands == ["nmap -sV <target>"]
    assert plan.policy_decisions["nmap -sV <target>"] == "caution"
    assert any("Lab profile" in warning for warning in plan.warnings)


def test_planner_is_passive_for_reporting_tool() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.rules_of_engagement.allowed_assets.append("203.0.113.5")

    plan = ToolPlanner().plan(engagement, "report-builder", "Write final report")

    assert not plan.candidate_commands
    assert not any("explicitly authorized" in warning for warning in plan.warnings)


def test_planner_gives_specific_caution_for_new_scanners() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.rules_of_engagement.allowed_assets.append("203.0.113.5")

    # Keyed by tool, not template text, so adapters can change their command templates.
    cautions = {"owasp-zap": "scanner policy", "trivy": "authorized images", "testssl": "TLS checks"}
    for tool, caution in cautions.items():
        plan = ToolPlanner().plan(engagement, tool, "Check the lab target")
        assert plan.policy_decisions, tool
        assert set(plan.policy_decisions.values()) == {"caution"}, tool
        assert any(caution in warning for warning in plan.warnings), tool
