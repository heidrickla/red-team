from pathlib import Path

import pytest

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.models import Engagement, EnvironmentProfile
from redteam_ai_toolkit.policy_packs import (
    PolicyPackRegistry,
    apply_policy_pack,
    default_policy_packs,
)
from redteam_ai_toolkit.storage import load_engagement, save_engagement


def test_registry_has_expected_packs() -> None:
    names = {pack.name for pack in PolicyPackRegistry().list()}

    assert names == {"internal-lab", "external-pentest", "cloud", "active-directory"}


def test_registry_get_is_case_insensitive_and_reports_unknown() -> None:
    registry = PolicyPackRegistry()

    assert registry.get("Internal-Lab").environment_profile is EnvironmentProfile.LAB
    with pytest.raises(KeyError):
        registry.get("does-not-exist")


def test_all_packs_inherit_baseline_forbidden_actions() -> None:
    for pack in default_policy_packs():
        assert "persistence" in pack.forbidden_actions
        assert "malware deployment" in pack.forbidden_actions


def test_apply_pack_sets_environment_and_merges_without_duplicates() -> None:
    engagement = Engagement(name="Demo", operator="Avery")
    engagement.rules_of_engagement.allowed_techniques.append("service enumeration")
    registry = PolicyPackRegistry()

    application = apply_policy_pack(engagement, registry.get("internal-lab"))

    assert engagement.rules_of_engagement.environment_profile is EnvironmentProfile.LAB
    # Pre-existing technique preserved and not duplicated.
    assert engagement.rules_of_engagement.allowed_techniques.count("service enumeration") == 1
    assert "service enumeration" not in application.allowed_techniques_added
    assert "nmap" in engagement.agent_controls.allowlist


def test_apply_pack_is_idempotent() -> None:
    engagement = Engagement(name="Demo", operator="Avery")
    registry = PolicyPackRegistry()
    pack = registry.get("cloud")

    first = apply_policy_pack(engagement, pack)
    second = apply_policy_pack(engagement, pack)

    assert first.allowed_techniques_added
    assert second.allowed_techniques_added == []
    assert second.forbidden_actions_added == []


def test_cli_apply_policy_pack_flow(tmp_path: Path, capsys) -> None:
    workspace = tmp_path / "demo"
    save_engagement(workspace, Engagement(name="Demo", operator="Avery"))

    assert main(["list-policy-packs"]) == 0
    assert "internal-lab" in capsys.readouterr().out

    assert main(["apply-policy-pack", str(workspace), "active-directory"]) == 0

    engagement = load_engagement(workspace)
    assert engagement.rules_of_engagement.environment_profile is EnvironmentProfile.INTERNAL
    assert "AD enumeration" in engagement.rules_of_engagement.allowed_techniques
    assert "credential dumping" in engagement.agent_controls.blocklist
    actions = {event["action"] for event in engagement.audit_log}
    assert "apply-policy-pack" in actions


def test_cli_apply_unknown_pack_errors(tmp_path: Path) -> None:
    workspace = tmp_path / "demo"
    save_engagement(workspace, Engagement(name="Demo", operator="Avery"))

    with pytest.raises((KeyError, SystemExit)):
        main(["apply-policy-pack", str(workspace), "nope"])
