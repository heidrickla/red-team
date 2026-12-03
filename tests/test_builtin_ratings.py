"""Built-in tools and imports store an outcome, so the report and the Tasks screen rate them like process runs."""
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from redteam_ai_toolkit.adapters.base import imported, import_adapter
from redteam_ai_toolkit.adapters.native import _tcp_rating, _tls_rating
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.report_generator import generate_markdown_report
from redteam_ai_toolkit.reporting import level_for
from redteam_ai_toolkit.storage import load_engagement, save_engagement

NUCLEI = Path(__file__).parent / "adapters" / "fixtures" / "nuclei" / "nuclei.jsonl"


@pytest.fixture
def lab(tmp_path):
    engagement = Engagement("Rating test", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32"]
    save_engagement(tmp_path / "eng", engagement)
    return LiveTools(tmp_path / "eng")


def _finish(lab, tool, action="run", **options):
    job = lab.prepare(tool, action, **options)
    result = lab.start(job["id"], background=False)
    assert result["status"] == "completed", result
    return result


def _imported(lab, tmp_path, tool, name, text):
    source = tmp_path / name
    source.write_text(text, encoding="utf-8")
    return _finish(lab, tool, "import", path=str(source))["result"]["outcome"]


def test_tcp_connect_run_is_rated_and_the_report_prints_its_color(lab):
    listener = socket.create_server(("127.0.0.1", 0))
    spare = socket.create_server(("127.0.0.1", 0))
    open_port, closed_port = listener.getsockname()[1], spare.getsockname()[1]
    spare.close()
    try:
        run = _finish(lab, "tcp-connect", target="127.0.0.1", ports=f"{open_port},{closed_port}")
    finally:
        listener.close()
    rating = run["result"]["outcome"]
    assert rating == {"level": "amber", "headline": "1 open TCP port of 2 checked on 127.0.0.1."}
    assert level_for(run) == "attention"
    report = generate_markdown_report(load_engagement(lab.workspace), lab.list(limit=None))
    assert "| amber (attention) | 1 open TCP port of 2 checked on 127.0.0.1. |" in report
    assert "Result not rated" not in report and "unavailable" not in report


def test_nuclei_import_rates_as_the_nuclei_run_does(lab):
    run = _finish(lab, "nuclei", "import", path=str(NUCLEI))
    assert run["result"]["outcome"]["level"] == "amber"
    assert run["result"]["outcome"]["headline"].endswith("in the import, the highest medium.")
    assert level_for(run) == "attention"


@pytest.fixture
def http_origin():
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def test_http_inspect_names_the_missing_headers(lab, http_origin):
    rating = _finish(lab, "http-inspect", target=http_origin)["result"]["outcome"]
    assert rating == {"level": "amber",
                      "headline": f"HTTP 200 from {http_origin}, missing content-security-policy, referrer-policy."}


def test_hash_and_report_are_grey_with_what_they_did(lab, tmp_path):
    source = tmp_path / "sample.bin"
    source.write_bytes(b"abc")
    assert _finish(lab, "file-hash", path=str(source))["result"]["outcome"] == {
        "level": "grey", "headline": "SHA-256 recorded for 3 bytes; a hash is not rated."}
    rating = _finish(lab, "report-builder")["result"]["outcome"]
    assert rating["level"] == "grey" and rating["headline"].startswith("Report written with 0 findings and 1 evidence record;")


NESSUS = ('<NessusClientData_v2><Report><ReportHost name="127.0.0.1">{items}</ReportHost></Report>'
          '</NessusClientData_v2>')
OPENVAS = "<report><results>{items}</results></report>"
BURP = "<issues>{items}</issues>"


@pytest.mark.parametrize(("tool", "name", "text", "level", "words"), [
    ("nessus-importer", "scan.xml", NESSUS.format(items='<ReportItem severity="3" pluginName="a"/>'
                                                       '<ReportItem severity="0" pluginName="b"/>'), "red", "the highest high"),
    ("nessus-importer", "scan.xml", NESSUS.format(items='<ReportItem severity="0" pluginName="b"/>'), "green",
     "1 informational Nessus item"),
    ("openvas-importer", "scan.xml", OPENVAS.format(items="<result><host>127.0.0.1</host><threat>Log</threat></result>"),
     "green", "informational"),
    ("openvas-importer", "scan.xml", OPENVAS.format(items="<result><host>127.0.0.1</host><threat>Alarm</threat></result>"),
     "red", "the highest critical"),
    ("openvas-importer", "scan.xml", OPENVAS.format(items="<result><host>127.0.0.1</host><threat>Medium</threat></result>"),
     "amber", "the highest medium"),
    ("burp-suite", "issues.xml", BURP.format(items='<issue><host ip="127.0.0.1">http://127.0.0.1</host><name>a</name>'
                                                  "<severity>Information</severity></issue>"), "green", "informational"),
    ("burp-suite", "issues.xml", BURP.format(items='<issue><host ip="127.0.0.1">http://127.0.0.1</host><name>a</name>'
                                                  "<severity>High</severity></issue>"), "red", "the highest high"),
    ("suricata-importer", "eve.jsonl", json.dumps({"event_type": "alert", "dest_ip": "127.0.0.1",
                                                   "alert": {"signature": "x"}}), "amber", "1 Suricata alert"),
    ("suricata-importer", "eve.jsonl", json.dumps({"event_type": "flow", "dest_ip": "127.0.0.1"}), "grey", "none an alert"),
    ("zeek-importer", "conn.log", json.dumps({"id.resp_h": "127.0.0.1"}), "grey", "1 discovery note added"),
    ("sigma-mapper", "rule.yml", "title: Suspicious login\n", "grey", "Suspicious login"),
    ("nmap", "scan.xml", '<nmaprun><host><address addr="127.0.0.1"/><ports><port portid="22" protocol="tcp">'
                         '<state state="open"/></port></ports></host></nmaprun>', "amber", "1 open TCP port on 1 host"),
], ids=["nessus-high", "nessus-info", "openvas-log", "openvas-alarm", "openvas-medium", "burp-info", "burp-high",
        "suricata-alert", "suricata-flow", "zeek", "sigma", "nmap"])
def test_each_import_vocabulary_rates(lab, tmp_path, tool, name, text, level, words):
    rating = _imported(lab, tmp_path, tool, name, text)
    assert rating["level"] == level and words in rating["headline"], rating


@pytest.mark.parametrize(("states", "level", "words"), [
    (["closed", "closed"], "green", "No open TCP port among the 2 checked"),
    (["closed", "unknown"], "grey", "1 of 2 gave no answer"),
    (["open", "unknown"], "amber", "1 open TCP port of 2"),
])
def test_tcp_rating(states, level, words):
    rating = _tcp_rating("127.0.0.1", [{"port": index, "state": state} for index, state in enumerate(states)])
    assert rating["level"] == level and words in rating["headline"]


@pytest.mark.parametrize(("result", "level", "words"), [
    ({"protocol": "TLSv1.3", "certificate_verified": True}, "green", "verified against the IP"),
    ({"protocol": "TLSv1.3", "certificate_verified": False, "verification_error": "self-signed certificate"}, "amber",
     "did not verify (self-signed certificate)"),
    ({"protocol": "TLSv1", "certificate_verified": True}, "amber", "an outdated protocol"),
])
def test_tls_rating(result, level, words):
    rating = _tls_rating({"target": "127.0.0.1", "port": 443, **result})
    assert rating["level"] == level and words in rating["headline"]


def test_an_import_cannot_be_registered_without_a_rating():
    with pytest.raises(TypeError, match="rate"):
        import_adapter("example", lambda context, path: {}, ".json")


def test_imported_names_what_was_added():
    assert imported({}) == "nothing added"
    assert imported({"endpoints_added": 2, "discovery_notes_added": 1}, refused=1) == \
        "2 endpoints and 1 discovery note added; 1 item outside scope refused"
    assert imported({"assets_added": 1, "services_added": 3, "relationships_added": 0}) == "1 asset and 3 services added"
