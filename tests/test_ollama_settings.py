from redteam_ai_toolkit.ai import (
    AiProviderType,
    AiSettings,
    OllamaInstance,
    ai_settings_from_json,
    next_ollama_id,
    provider_from_settings,
    validate_ollama_url,
)
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import handle_chat_message, update_ai_settings


def test_ollama_settings_round_trip(tmp_path) -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.ai_settings.provider_type = AiProviderType.OLLAMA
    engagement.ai_settings.ollama_instances.append(
        OllamaInstance(
            id="OLL-0001",
            name="ollama-lab-01",
            base_url="http://203.0.113.30:11434",
            default_model="llama3.1",
        )
    )
    engagement.ai_settings.default_ollama_instance_id = "OLL-0001"
    save_engagement(tmp_path, engagement)

    loaded = load_engagement(tmp_path)

    assert loaded.ai_settings.provider_type is AiProviderType.OLLAMA
    assert loaded.ai_settings.default_ollama().name == "ollama-lab-01"


def test_validate_ollama_url() -> None:
    assert validate_ollama_url("http://203.0.113.30:11434/") == "http://203.0.113.30:11434"


def test_next_ollama_id() -> None:
    settings = AiSettings(ollama_instances=[OllamaInstance("OLL-0001", "one", "http://one:11434")])

    assert next_ollama_id(settings) == "OLL-0002"


def test_provider_falls_back_to_offline_when_no_ollama() -> None:
    provider = provider_from_settings(AiSettings(provider_type=AiProviderType.OLLAMA))

    assert "Offline assistant draft" in provider.complete([])


def test_cli_add_and_use_ollama(tmp_path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    main(
        [
            "add-ollama",
            str(tmp_path),
            "--name",
            "ollama-lab-01",
            "--url",
            "http://203.0.113.30:11434",
            "--model",
            "llama3.1",
        ]
    )
    main(["use-ollama", str(tmp_path), "OLL-0001"])
    engagement = load_engagement(tmp_path)

    assert engagement.ai_settings.provider_type is AiProviderType.OLLAMA
    assert engagement.ai_settings.default_ollama_instance_id == "OLL-0001"
    assert engagement.audit_log[-1]["action"] == "use-ollama"


def test_chat_add_and_use_ollama(tmp_path) -> None:
    main(["init-engagement", str(tmp_path), "--name", "Demo Lab", "--operator", "Avery"])

    add_response = handle_chat_message(
        tmp_path,
        "/add-ollama http://203.0.113.30:11434 llama3.1 ollama-lab-01",
    )
    use_response = handle_chat_message(tmp_path, "/use-ollama OLL-0001")
    engagement = load_engagement(tmp_path)

    assert add_response.mode == "ai-settings"
    assert use_response.mode == "ai-settings"
    assert engagement.ai_settings.default_ollama().name == "ollama-lab-01"


def test_ui_updates_ai_settings(tmp_path) -> None:
    engagement = Engagement(name="Demo Lab", operator="Avery")
    engagement.ai_settings.ollama_instances.append(
        OllamaInstance("OLL-0001", "ollama-lab-01", "http://203.0.113.30:11434")
    )
    save_engagement(tmp_path, engagement)

    result = update_ai_settings(
        tmp_path,
        {"provider_type": "ollama", "default_ollama_instance_id": "OLL-0001"},
    )

    assert result["ai_settings"]["provider_type"] == "ollama"
    assert result["ai_settings"]["default_ollama_instance_id"] == "OLL-0001"


def test_ai_settings_from_json_defaults() -> None:
    settings = ai_settings_from_json({})

    assert settings.provider_type is AiProviderType.OFFLINE
    assert settings.ollama_instances == []
