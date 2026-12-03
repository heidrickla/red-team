import json
from pathlib import Path

import pytest

from redteam_ai_toolkit.ai import (
    AiMessage,
    AiProviderType,
    DeterministicAiProvider,
    HostedAiProvider,
    HostedProviderConfig,
    provider_from_settings,
)
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.tools import ToolRegistry


def test_hosted_provider_builds_openai_compatible_request(monkeypatch) -> None:
    monkeypatch.setenv("REDTEAM_TEST_KEY", "secret-token")
    config = HostedProviderConfig(
        base_url="https://api.example.com/v1",
        model="gpt-4o-mini",
        api_key_env="REDTEAM_TEST_KEY",
    )
    provider = HostedAiProvider(config)

    request = provider.build_request([AiMessage(role="user", content="hello")])

    assert request.full_url == "https://api.example.com/v1/chat/completions"
    assert request.get_header("Authorization") == "Bearer secret-token"
    body = json.loads(request.data.decode("utf-8"))
    assert body["model"] == "gpt-4o-mini"
    assert body["messages"][0]["content"] == "hello"


def test_hosted_provider_requires_env_key(monkeypatch) -> None:
    monkeypatch.delenv("REDTEAM_MISSING_KEY", raising=False)
    provider = HostedAiProvider(
        HostedProviderConfig(
            base_url="https://api.example.com/v1",
            model="m",
            api_key_env="REDTEAM_MISSING_KEY",
        )
    )

    with pytest.raises(RuntimeError):
        provider.build_request([AiMessage(role="user", content="hi")])


def test_api_key_is_never_persisted(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("REDTEAM_TEST_KEY", "super-secret")
    engagement = Engagement(name="Demo", operator="Avery")
    engagement.ai_settings.hosted_provider = HostedProviderConfig(
        base_url="https://api.example.com/v1",
        model="m",
        api_key_env="REDTEAM_TEST_KEY",
    )
    engagement.ai_settings.provider_type = AiProviderType.HOSTED
    save_engagement(tmp_path, engagement)

    raw = (tmp_path / "engagement.json").read_text(encoding="utf-8")
    assert "super-secret" not in raw
    assert "REDTEAM_TEST_KEY" in raw

    reloaded = load_engagement(tmp_path)
    assert reloaded.ai_settings.hosted_provider.api_key_env == "REDTEAM_TEST_KEY"
    assert reloaded.ai_settings.provider_type is AiProviderType.HOSTED


def test_provider_routing_falls_back_when_unconfigured() -> None:
    unconfigured = Engagement(name="Demo", operator="Avery")
    unconfigured.ai_settings.provider_type = AiProviderType.HOSTED

    provider = provider_from_settings(unconfigured.ai_settings)

    assert isinstance(provider, DeterministicAiProvider)


def test_provider_routing_selects_hosted_when_configured() -> None:
    engagement = Engagement(name="Demo", operator="Avery")
    engagement.ai_settings.provider_type = AiProviderType.HOSTED
    engagement.ai_settings.hosted_provider = HostedProviderConfig(
        base_url="https://api.example.com/v1",
        model="m",
        api_key_env="REDTEAM_TEST_KEY",
    )

    provider = provider_from_settings(engagement.ai_settings)

    assert isinstance(provider, HostedAiProvider)


def test_cli_set_hosted_provider_flow(tmp_path: Path, capsys) -> None:
    workspace = tmp_path / "demo"
    save_engagement(workspace, Engagement(name="Demo", operator="Avery"))

    assert (
        main(
            [
                "set-hosted-provider",
                str(workspace),
                "--base-url",
                "https://api.example.com/v1",
                "--model",
                "gpt-4o-mini",
                "--api-key-env",
                "REDTEAM_TEST_KEY",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert "REDTEAM_TEST_KEY" in out

    engagement = load_engagement(workspace)
    assert engagement.ai_settings.provider_type is AiProviderType.HOSTED
    assert engagement.ai_settings.hosted_provider.model == "gpt-4o-mini"

    assert main(["set-ai-provider", str(workspace), "offline"]) == 0
    assert load_engagement(workspace).ai_settings.provider_type is AiProviderType.OFFLINE


def test_cli_set_hosted_provider_rejects_bad_url(tmp_path: Path) -> None:
    workspace = tmp_path / "demo"
    save_engagement(workspace, Engagement(name="Demo", operator="Avery"))

    with pytest.raises(ValueError):
        main(
            [
                "set-hosted-provider",
                str(workspace),
                "--base-url",
                "ftp://nope",
                "--model",
                "m",
                "--api-key-env",
                "X",
            ]
        )


def test_tool_registry_includes_new_tools() -> None:
    names = {tool.name for tool in ToolRegistry().list()}

    assert {"scoutsuite", "subfinder", "kube-bench"} <= names
