import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from redteam_ai_toolkit.ai import AiMessage, HostedAiProvider, HostedProviderConfig, validate_api_key_env
from redteam_ai_toolkit.cli import main
from redteam_ai_toolkit.importers import import_burp_xml, import_nmap_xml
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import save_engagement

HELLO = [AiMessage(role="user", content="hi")]


def _hosted(base_url="https://api.example.com/v1", api_key_env="REDTEAM_TEST_KEY"):
    return HostedAiProvider(HostedProviderConfig(base_url=base_url, model="m", api_key_env=api_key_env))


@pytest.mark.parametrize(
    "base_url",
    ["file:///etc/passwd", "ftp://api.example.com/v1", "https://user:pw@example.com/v1", "https://api.example.com/v1?x=1", "https:///v1"],
)
def test_hosted_base_url_must_be_a_plain_http_url(base_url, monkeypatch):
    monkeypatch.setenv("REDTEAM_TEST_KEY", "k")
    with pytest.raises(ValueError):
        _hosted(base_url=base_url).build_request(HELLO)


@pytest.mark.parametrize("name", ["GITHUB_TOKEN", "PATH", "HA_TOKEN", "AWS_SECRET_ACCESS_KEY", "openai_api_key", "REDTEAM_"])
def test_hosted_key_variable_must_match_the_name_pattern(name, monkeypatch):
    monkeypatch.setenv(name, "value-that-must-not-be-sent")
    with pytest.raises(ValueError):
        _hosted(api_key_env=name).build_request(HELLO)


def test_hosted_key_variable_names_that_are_accepted(monkeypatch):
    for name in ("REDTEAM_AI_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        assert validate_api_key_env(name) == name
    monkeypatch.setenv("OPENAI_API_KEY", "k")
    request = _hosted(api_key_env="OPENAI_API_KEY").build_request(HELLO)
    assert request.full_url == "https://api.example.com/v1/chat/completions"


def test_cli_refuses_an_unpatterned_key_variable(tmp_path: Path):
    save_engagement(tmp_path, Engagement(name="Demo", operator="Avery"))
    with pytest.raises(ValueError):
        main(["set-hosted-provider", str(tmp_path), "--base-url", "https://api.example.com/v1", "--model", "m", "--api-key-env", "GITHUB_TOKEN"])


@contextmanager
def _server(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_hosted_call_does_not_follow_a_redirect_with_the_token(monkeypatch):
    reached = []

    class Elsewhere(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return

        def do_GET(self):
            reached.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()

        do_POST = do_GET

    with _server(Elsewhere) as other:
        target = f"http://127.0.0.1:{other.server_address[1]}/v1/chat/completions"

        class Redirector(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_POST(self):
                self.send_response(302)
                self.send_header("Location", target)
                self.send_header("Content-Length", "0")
                self.end_headers()

        with _server(Redirector) as first:
            monkeypatch.setenv("REDTEAM_TEST_KEY", "k")
            provider = _hosted(base_url=f"http://127.0.0.1:{first.server_address[1]}/v1")
            with pytest.raises(ValueError, match="redirected"):
                provider.complete(HELLO)
    assert reached == []


NMAP = '<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n<nmaprun><host><address addr="192.0.2.5"/><ports/></host></nmaprun>\n'
BURP = '<?xml version="1.0"?>\n<!DOCTYPE issues [\n<!ELEMENT issues (issue*)>\n<!ATTLIST issues burpVersion CDATA "">\n]>\n<issues burpVersion="2024"><issue><name>Thing</name></issue></issues>\n'
LAUGHS = '<?xml version="1.0"?>\n<!DOCTYPE nmaprun [\n<!ENTITY a "aaaaaaaaaa">\n<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">\n]>\n<nmaprun><host><address addr="&b;"/></host></nmaprun>\n'


def test_scanner_xml_with_entity_declarations_is_refused(tmp_path: Path):
    good, burp, bad = tmp_path / "nmap.xml", tmp_path / "burp.xml", tmp_path / "laughs.xml"
    good.write_text(NMAP, encoding="utf-8")
    burp.write_text(BURP, encoding="utf-8")
    bad.write_text(LAUGHS, encoding="utf-8")
    engagement = Engagement(name="Demo", operator="Avery")
    assert import_nmap_xml(engagement, good)["assets_added"] == 1
    assert import_burp_xml(engagement, burp)["discovery_notes_added"] == 1
    with pytest.raises(ValueError, match="entity"):
        import_nmap_xml(engagement, bad)
    assert len(engagement.attack_surface.assets) == 1
