from pathlib import Path

from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.exploration import ExplorationStatus, ExploratoryPlanner
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement
from redteam_ai_toolkit.web import handle_chat_message


def test_exploratory_planner_starts_lab_thread() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")

    thread = ExploratoryPlanner().start(
        engagement,
        "Find authorization bugs in project sharing",
    )

    assert thread.id == "EXP-0001"
    assert thread.status is ExplorationStatus.OPEN
    assert thread.next_questions
    assert thread.suggested_actions


def test_cli_starts_and_updates_exploration_thread(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    main(["explore", str(tmp_path), "Find authorization bugs in project sharing"])
    main(
        [
            "add-observation",
            str(tmp_path),
            "EXP-0001",
            "A viewer can request metadata for another user's project.",
        ]
    )
    engagement = load_engagement(tmp_path)

    assert engagement.exploration_threads[0].id == "EXP-0001"
    assert engagement.exploration_threads[0].status is ExplorationStatus.INVESTIGATING
    assert engagement.exploration_threads[0].observations == [
        "A viewer can request metadata for another user's project."
    ]


def test_chat_can_start_exploration_thread(tmp_path: Path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    response = handle_chat_message(
        tmp_path,
        "/explore Find authorization bugs in project sharing",
    )
    engagement = load_engagement(tmp_path)

    assert response.mode == "exploration"
    assert engagement.exploration_threads[0].objective == "Find authorization bugs in project sharing"
    assert engagement.audit_log[-1]["action"] == "chat-start-exploration"
