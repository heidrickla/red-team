"""Every outbound call of the console refuses a redirect, so a token or a guarded POST never reaches a second host."""
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redteam_ai_toolkit.ai import (
    AiMessage,
    HostedAiProvider,
    HostedProviderConfig,
    OllamaAiProvider,
    OllamaInstance,
    check_ollama_health,
    discover_ollama_models,
)
from redteam_ai_toolkit.notifications import NotificationChannel, dispatch

HELLO = [AiMessage(role="user", content="hi")]


def _webhook(url):
    channel = NotificationChannel(name="hook", kind="webhook", url=url, token_env="REDTEAM_TEST_KEY", allow_local=True)
    result = dispatch([channel], {"type": "finding_created", "severity": "High", "title": "t"})[0]
    if not result["ok"]:
        raise ValueError(result["error"])


CALLS = {
    "webhook": _webhook,
    "hosted": lambda url: HostedAiProvider(HostedProviderConfig(url, "m", "REDTEAM_TEST_KEY")).complete(HELLO),
    "ollama-chat": lambda url: OllamaAiProvider(OllamaInstance("OLL-0001", "lab", url)).complete(HELLO),
    "ollama-health": lambda url: check_ollama_health(OllamaInstance("OLL-0001", "lab", url)),
    "ollama-discovery": discover_ollama_models,
}


@contextmanager
def _server(status, location=""):
    reached = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            reached.append(self.headers.get("Authorization"))
            body = b"" if location else b"{}"
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_GET

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", reached
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("name", CALLS)
def test_no_call_follows_a_redirect(name, monkeypatch):
    monkeypatch.setenv("REDTEAM_TEST_KEY", "k")
    with _server(200) as (elsewhere, reached), _server(302, f"{elsewhere}/elsewhere") as (first, asked):
        with pytest.raises(ValueError, match="redirected"):
            CALLS[name](first)
    assert len(asked) == 1 and reached == []


@pytest.mark.parametrize("name", CALLS)
def test_no_call_opens_a_local_file(name, monkeypatch, tmp_path):
    # Settings are read back from the engagement file, so the URL checks made on entry do not cover them.
    monkeypatch.setenv("REDTEAM_TEST_KEY", "k")
    for path in ("api/chat", "api/tags"):
        (tmp_path / path).parent.mkdir(exist_ok=True)
        (tmp_path / path).write_text('{"models": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="(?i)http"):
        CALLS[name](tmp_path.as_uri())
