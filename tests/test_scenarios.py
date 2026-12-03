from pathlib import Path

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.scenarios import ScenarioCategory, ScenarioRegistry, seed_scenario
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.test_cases import TestCaseGenerator
from redteam_ai_toolkit.web import handle_chat_message


def test_scenario_registry_contains_realistic_lab_examples() -> None:
    names = {scenario.name for scenario in ScenarioRegistry().list()}

    assert {
        "project-object-ownership",
        "tenant-boundary-reporting",
        "file-upload-validation",
        "checkout-state-transition",
    }.issubset(names)


def test_can_filter_scenarios_by_category() -> None:
    scenarios = ScenarioRegistry().list(category=ScenarioCategory.AUTHORIZATION)

    assert [scenario.name for scenario in scenarios] == ["project-object-ownership"]


def test_seed_scenario_adds_inventory_and_discovery() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    scenario = ScenarioRegistry().get("project-object-ownership")

    seeded = seed_scenario(engagement, scenario)

    assert seeded["asset_ids"] == ["AST-0001"]
    assert seeded["discovery_ids"] == ["DSC-0001"]
    assert engagement.attack_surface.assets[0].name == "Project Portal"
    assert engagement.attack_surface.discovery_notes[0].source == "scenario:project-object-ownership"


def test_seeded_scenario_feeds_test_generation() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    seed_scenario(engagement, ScenarioRegistry().get("project-object-ownership"))

    tests = TestCaseGenerator().generate(engagement, objective="Find object ownership gaps")

    titles = {test.title for test in tests}
    assert "Compare role access across Project Portal" in titles
    assert "Follow up discovery: Viewer can request another project by numeric ID" in titles


def test_cli_seeds_example(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    main(["seed-example", str(tmp_path), "tenant-boundary-reporting"])
    engagement = load_engagement(tmp_path)

    assert engagement.attack_surface.assets[0].name == "Reporting Dashboard"
    assert engagement.audit_log[-1]["action"] == "seed-example"


def test_chat_seeds_example(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    response = handle_chat_message(tmp_path, "/seed-example file-upload-validation")
    engagement = load_engagement(tmp_path)

    assert response.mode == "seed-example"
    assert engagement.attack_surface.assets[0].name == "Document Center"
    assert engagement.audit_log[-1]["action"] == "chat-seed-example"
