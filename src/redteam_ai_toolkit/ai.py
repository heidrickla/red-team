from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from enum import Enum
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener, urlopen


@dataclass(frozen=True)
class AiMessage:
    role: str
    content: str


class AiProvider(Protocol):
    """Provider boundary for local or hosted LLM implementations."""

    def complete(self, messages: list[AiMessage]) -> str:
        """Return a model response for the supplied chat-style messages."""


class AiProviderType(str, Enum):
    OFFLINE = "offline"
    OLLAMA = "ollama"
    HOSTED = "hosted"


@dataclass
class OllamaInstance:
    id: str
    name: str
    base_url: str
    default_model: str = "llama3.1"
    enabled: bool = True
    notes: str = ""

    def to_json(self) -> dict[str, object]:
        return {
            "id": self.id,
            "name": self.name,
            "base_url": self.base_url,
            "default_model": self.default_model,
            "enabled": self.enabled,
            "notes": self.notes,
        }


@dataclass
class HostedProviderConfig:
    """Configuration for an OpenAI-compatible hosted chat endpoint.

    The API key is referenced by environment-variable name and resolved at call
    time; the key itself is never stored in the engagement file.
    """

    base_url: str = ""
    model: str = ""
    api_key_env: str = ""

    def is_configured(self) -> bool:
        return bool(self.base_url and self.model and self.api_key_env)

    def to_json(self) -> dict[str, object]:
        return {
            "base_url": self.base_url,
            "model": self.model,
            "api_key_env": self.api_key_env,
        }


@dataclass
class AiSettings:
    provider_type: AiProviderType = AiProviderType.OFFLINE
    default_ollama_instance_id: str = ""
    ollama_instances: list[OllamaInstance] | None = None
    hosted_provider: HostedProviderConfig | None = None

    def __post_init__(self) -> None:
        if self.ollama_instances is None:
            self.ollama_instances = []
        if self.hosted_provider is None:
            self.hosted_provider = HostedProviderConfig()

    def to_json(self) -> dict[str, object]:
        hosted = self.hosted_provider or HostedProviderConfig()
        return {
            "provider_type": self.provider_type.value,
            "default_ollama_instance_id": self.default_ollama_instance_id,
            "ollama_instances": [item.to_json() for item in self.ollama_instances or []],
            "hosted_provider": hosted.to_json(),
        }

    def default_ollama(self) -> OllamaInstance | None:
        instances = self.ollama_instances or []
        for instance in instances:
            if instance.id == self.default_ollama_instance_id and instance.enabled:
                return instance
        return next((item for item in instances if item.enabled), None)


class DeterministicAiProvider:
    """Safe default provider used for tests and offline operation.

    It intentionally does not call a model. This keeps the initial toolkit useful
    without creating network, credential, or provider coupling.
    """

    def complete(self, messages: list[AiMessage]) -> str:
        user_messages = [message.content for message in messages if message.role == "user"]
        prompt = user_messages[-1] if user_messages else ""
        return (
            "Offline assistant draft:\n"
            "- Validate the request against the rules of engagement.\n"
            "- Preserve evidence before drawing conclusions.\n"
            "- Prefer low-noise, reversible checks.\n"
            f"- Prompt reviewed: {prompt[:180]}"
        )


class OllamaAiProvider:
    def __init__(self, instance: OllamaInstance, timeout_seconds: int = 30) -> None:
        self.instance = instance
        self.timeout_seconds = timeout_seconds

    def complete(self, messages: list[AiMessage]) -> str:
        payload = {
            "model": self.instance.default_model,
            "messages": [{"role": item.role, "content": item.content} for item in messages],
            "stream": False,
        }
        request = Request(
            f"{self.instance.base_url.rstrip('/')}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"content-type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=self.timeout_seconds) as response:
            raw = json.loads(response.read().decode("utf-8"))
        message = raw.get("message", {})
        content = message.get("content", "")
        return str(content).strip() or "Ollama returned an empty response."


class HostedAiProvider:
    """OpenAI-compatible hosted chat provider.

    The API key is read from the environment variable named in the config at
    call time and never persisted. If the variable is unset, a clear error is
    raised rather than sending an unauthenticated request.
    """

    def __init__(self, config: HostedProviderConfig, timeout_seconds: int = 30) -> None:
        self.config = config
        self.timeout_seconds = timeout_seconds

    def _api_key(self) -> str:
        key = os.environ.get(validate_api_key_env(self.config.api_key_env), "")
        if not key:
            raise RuntimeError(
                f"Environment variable '{self.config.api_key_env}' is not set; "
                "cannot authenticate to the hosted AI provider."
            )
        return key

    def build_request(self, messages: list[AiMessage]) -> Request:
        payload = {
            "model": self.config.model,
            "messages": [{"role": item.role, "content": item.content} for item in messages],
            "stream": False,
        }
        url = f"{validate_hosted_url(self.config.base_url)}/chat/completions"
        return Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "content-type": "application/json",
                "authorization": f"Bearer {self._api_key()}",
            },
            method="POST",
        )

    def complete(self, messages: list[AiMessage]) -> str:
        request = self.build_request(messages)
        # A redirect would carry the bearer token to another URL, so none is followed.
        with build_opener(_HostedNoRedirect()).open(request, timeout=self.timeout_seconds) as response:
            raw = json.loads(response.read().decode("utf-8"))
        choices = raw.get("choices", [])
        if not choices:
            return "Hosted provider returned no choices."
        content = choices[0].get("message", {}).get("content", "")
        return str(content).strip() or "Hosted provider returned an empty response."


def next_ollama_id(settings: AiSettings) -> str:
    return f"OLL-{len(settings.ollama_instances or []) + 1:04d}"


def validate_http_url(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Base URL must be an http or https URL.")
    return base_url.rstrip("/")


def validate_ollama_url(base_url: str) -> str:
    return validate_http_url(base_url)


# The hosted key comes from the toolkit's own variables or a provider's *_API_KEY, never any variable.
API_KEY_ENV_PATTERN = re.compile(r"REDTEAM_[A-Z0-9_]+|[A-Z][A-Z0-9_]*_API_KEY")


def validate_api_key_env(name: str) -> str:
    if not API_KEY_ENV_PATTERN.fullmatch(name):
        raise ValueError("The API key environment variable must be named REDTEAM_<NAME> or <PROVIDER>_API_KEY.")
    return name


def validate_hosted_url(base_url: str) -> str:
    base_url = validate_http_url(base_url.strip())
    parsed = urlparse(base_url)
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Enter an HTTP(S) provider base URL without credentials, query, or fragment.")
    _ = parsed.port
    if any(character.isspace() for character in base_url):
        raise ValueError("The provider base URL cannot contain whitespace.")
    return base_url


class _HostedNoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("The hosted provider redirected the request. Enter the provider's direct base URL.")


class _OllamaNoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Ollama redirected the request. Enter the server's direct base URL.")


def discover_ollama_models(base_url: str, timeout_seconds: float = 5) -> dict[str, object]:
    """List the specified server's advertised models, without saving or invoking one."""
    base_url = validate_ollama_url(base_url.strip())
    parsed = urlparse(base_url)
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Enter an HTTP(S) server base URL without credentials, query, or fragment.")
    # Force validation of malformed and out-of-range ports before making a request.
    _ = parsed.port
    if any(character.isspace() for character in base_url):
        raise ValueError("The Ollama server URL cannot contain whitespace.")
    request = Request(f"{base_url}/api/tags", headers={"Accept": "application/json"}, method="GET")
    # Query only the entered server; no redirects, ambient proxies, or credentials.
    opener = build_opener(ProxyHandler({}), _OllamaNoRedirect())
    limit = 1024 * 1024
    try:
        with opener.open(request, timeout=timeout_seconds) as response:
            body = response.read(limit + 1)
    except HTTPError as exc:
        raise ValueError(f"Ollama returned HTTP {exc.code}. Check the server URL and access configuration.") from exc
    except (URLError, OSError) as exc:
        raise ValueError(
            "Could not reach Ollama. Check the address, port, and HTTP/HTTPS scheme "
            "(a standard local Ollama server uses http://localhost:11434). "
            "TLS certificate verification remains enabled."
        ) from exc
    if len(body) > limit:
        raise ValueError("Ollama model response exceeds the 1 MiB limit.")
    try:
        raw = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("The server did not return valid Ollama model JSON.") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("models"), list):
        raise ValueError("The server response is missing an Ollama models list.")
    models = {}
    for item in raw["models"]:
        if not isinstance(item, dict):
            raise ValueError("Ollama returned an invalid model entry.")
        name = item.get("name") or item.get("model")
        if not isinstance(name, str) or not name.strip() or len(name) > 512 or any(c.isspace() for c in name):
            raise ValueError("Ollama returned an invalid model name.")
        details = item.get("details") or {}
        if not isinstance(details, dict):
            details = {}
        models[name] = {
            "name": name,
            "parameter_size": str(details.get("parameter_size", ""))[:80],
            "quantization_level": str(details.get("quantization_level", ""))[:80],
        }
    return {"base_url": base_url, "models": sorted(models.values(), key=lambda item: item["name"].casefold())}


def check_ollama_health(instance: OllamaInstance, timeout_seconds: int = 5) -> dict[str, object]:
    request = Request(f"{instance.base_url.rstrip('/')}/api/tags", method="GET")
    with urlopen(request, timeout=timeout_seconds) as response:
        raw = json.loads(response.read().decode("utf-8"))
    models = [item.get("name", "") for item in raw.get("models", [])]
    return {"ok": True, "models": models}


def ai_settings_from_json(raw: dict[str, object] | None) -> AiSettings:
    raw = raw or {}
    hosted_raw = raw.get("hosted_provider") or {}
    return AiSettings(
        provider_type=AiProviderType(str(raw.get("provider_type", AiProviderType.OFFLINE.value))),
        default_ollama_instance_id=str(raw.get("default_ollama_instance_id", "")),
        ollama_instances=[
            OllamaInstance(
                id=str(item["id"]),
                name=str(item["name"]),
                base_url=str(item["base_url"]),
                default_model=str(item.get("default_model", "llama3.1")),
                enabled=bool(item.get("enabled", True)),
                notes=str(item.get("notes", "")),
            )
            for item in raw.get("ollama_instances", [])  # type: ignore[union-attr]
        ],
        hosted_provider=HostedProviderConfig(
            base_url=str(hosted_raw.get("base_url", "")),  # type: ignore[union-attr]
            model=str(hosted_raw.get("model", "")),  # type: ignore[union-attr]
            api_key_env=str(hosted_raw.get("api_key_env", "")),  # type: ignore[union-attr]
        ),
    )


def provider_from_settings(settings: AiSettings) -> AiProvider:
    if settings.provider_type is AiProviderType.OLLAMA:
        instance = settings.default_ollama()
        if instance is not None:
            return OllamaAiProvider(instance)
    elif settings.provider_type is AiProviderType.HOSTED:
        hosted = settings.hosted_provider or HostedProviderConfig()
        if hosted.is_configured():
            return HostedAiProvider(hosted)
    return DeterministicAiProvider()
