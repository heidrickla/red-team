import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import pytest

from redteam_ai_toolkit.ai import discover_ollama_models
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import create_server


@contextmanager
def running(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@contextmanager
def model_server(payload, status=200):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            requests.append(self.path)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if status == 302:
                self.send_header("Location", "/must-not-follow")
            self.end_headers()
            self.wfile.write(body)

    with running(ThreadingHTTPServer(("127.0.0.1", 0), Handler)) as url:
        yield url, requests


def test_discovers_sorted_unique_models_and_details_without_inference(monkeypatch):
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    with model_server({"models": [
        {"name": "qwen:14b", "details": {"parameter_size": "14B", "quantization_level": "Q4_K_M"}},
        {"model": "llama:8b"}, {"name": "llama:8b"},
    ]}) as (url, requests):
        result = discover_ollama_models(url + "/")
    assert requests == ["/api/tags"]
    assert result["base_url"] == url
    assert [item["name"] for item in result["models"]] == ["llama:8b", "qwen:14b"]
    assert result["models"][1]["parameter_size"] == "14B"


def test_empty_server_is_a_success_not_a_connection_failure():
    with model_server({"models": []}) as (url, _):
        assert discover_ollama_models(url)["models"] == []


@pytest.mark.parametrize("payload,match", [
    (b"not json", "valid Ollama model JSON"),
    ({"error": "not Ollama"}, "missing an Ollama models list"),
    ({"models": {}}, "missing an Ollama models list"),
    ({"models": [42]}, "invalid model entry"),
    ({"models": [{"name": "bad name"}]}, "invalid model name"),
    ({"models": [{"name": ""}]}, "invalid model name"),
    (b" " * (1024 * 1024 + 1), "1 MiB"),
], ids=["non-json", "missing-models", "invalid-models-type", "invalid-entry", "whitespace-name", "empty-name", "oversized"])
def test_invalid_or_oversized_responses_have_actionable_errors(payload, match):
    with model_server(payload) as (url, _):
        with pytest.raises(ValueError, match=match):
            discover_ollama_models(url)


def test_http_failure_reports_status():
    with model_server({"error": "unavailable"}, 503) as (url, _):
        with pytest.raises(ValueError, match="HTTP 503"):
            discover_ollama_models(url)


def test_redirects_are_not_followed():
    with model_server({}, 302) as (url, requests):
        with pytest.raises(ValueError, match="redirected"):
            discover_ollama_models(url)
    assert requests == ["/api/tags"]


@pytest.mark.parametrize("url", ["", "localhost:11434", "file:///etc/passwd", "http://user:secret@localhost", "http://localhost?token=x", "http://localhost/#x", "http://localhost:99999", "http://local host"])
def test_invalid_urls_are_rejected_before_network_access(url, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("Invalid URL must not create a network request")

    monkeypatch.setattr("redteam_ai_toolkit.ai.build_opener", unexpected)
    with pytest.raises(ValueError):
        discover_ollama_models(url)


@pytest.mark.parametrize("failure", [URLError("refused"), TimeoutError("timeout")])
def test_connection_errors_and_socket_timeouts_are_explained(failure, monkeypatch):
    class FailedOpener:
        def open(self, request, timeout):
            assert timeout == 5
            raise failure

    monkeypatch.setattr("redteam_ai_toolkit.ai.build_opener", lambda *args: FailedOpener())
    with pytest.raises(ValueError, match="HTTP/HTTPS scheme"):
        discover_ollama_models("http://127.0.0.1:11434")


def test_ui_model_endpoint_works_before_registration_and_does_not_save(tmp_path):
    engagement = Engagement(name="Model lookup", operator="Avery")
    save_engagement(tmp_path, engagement)
    before = load_engagement(tmp_path).to_json()
    with model_server({"models": [{"name": "test-model:latest"}]}) as (ollama_url, _):
        with running(ui := create_server(tmp_path, "127.0.0.1", 0)) as ui_url:
            request = Request(ui_url + "/api/ollama-models", data=json.dumps({"base_url": ollama_url}).encode(), headers={"Content-Type": "application/json", "Origin": ui_url, "X-RedTeam-Token": ui.session_token})
            with urlopen(request, timeout=5) as response:
                result = json.load(response)
            assert result["models"][0]["name"] == "test-model:latest"
    assert load_engagement(tmp_path).to_json() == before


def test_ui_model_endpoint_returns_json_validation_error(tmp_path):
    save_engagement(tmp_path, Engagement(name="Model lookup", operator="Avery"))
    with running(ui := create_server(tmp_path, "127.0.0.1", 0)) as ui_url:
        request = Request(ui_url + "/api/ollama-models", data=b'{"base_url":"file:///invalid"}', headers={"Content-Type": "application/json", "X-RedTeam-Token": ui.session_token})
        with pytest.raises(HTTPError) as error:
            urlopen(request, timeout=5)
        assert error.value.code == 400
        assert "http or https" in json.load(error.value)["error"]
