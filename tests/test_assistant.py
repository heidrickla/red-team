from redteam_ai_toolkit.assistant import ScopeAwareAssistant
from redteam_ai_toolkit.models import Engagement


def test_recommends_scope_first_next_steps() -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.rules_of_engagement.allowed_assets.append("203.0.113.5")

    recommendation = ScopeAwareAssistant().recommend_next_steps(
        engagement,
        "Validate exposed web services",
    )

    assert "Offline assistant draft" in recommendation.summary
    assert any("rules of engagement" in step for step in recommendation.next_steps)
    assert "credential theft" in recommendation.blocked_considerations


def test_reviews_candidate_command_through_policy() -> None:
    recommendation = ScopeAwareAssistant().review_candidate_command(
        "mimikatz sekurlsa::logonpasswords"
    )

    assert "block" in recommendation.summary
    assert recommendation.blocked_considerations
    assert "Do not run" in recommendation.next_steps[0]
