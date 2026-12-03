from redteam_ai_toolkit.runbooks import RunbookCategory, RunbookRegistry


def test_registry_contains_common_access_runbooks() -> None:
    names = {runbook.name for runbook in RunbookRegistry().list()}

    assert {
        "web-application",
        "linux-host",
        "windows-host",
        "active-directory",
        "cloud-account",
        "database",
        "network-device",
        "kubernetes-cluster",
    }.issubset(names)


def test_runbooks_emphasize_authorization_and_safety() -> None:
    runbook = RunbookRegistry().get("active-directory")

    assert runbook.authorization_checks
    assert runbook.safe_access_steps
    assert any("Do not" in note for note in runbook.safety_notes)


def test_can_filter_runbooks_by_category() -> None:
    runbooks = RunbookRegistry().list(category=RunbookCategory.CLOUD)

    assert [runbook.name for runbook in runbooks] == ["cloud-account"]
