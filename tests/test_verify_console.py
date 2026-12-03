"""scripts/verify_console.py builds the documented lab engagement, scans only ports it controls, and tears down to nothing."""
import http.client
import importlib.util
import sys
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.storage import load_engagement

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify_console.py"
_spec = importlib.util.spec_from_file_location("verify_console", SCRIPT)
verify = importlib.util.module_from_spec(_spec)
sys.modules["verify_console"] = verify
_spec.loader.exec_module(verify)


def _build(base):
    try:
        return verify.build(base)
    except BaseException:
        if (base / verify.STATE).exists():
            verify.teardown(base)
        raise


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    base = tmp_path_factory.mktemp("verify") / "lab"
    state = _build(base)
    yield base, state
    if (base / verify.STATE).exists():
        verify.teardown(base)


def test_scope_holds_only_the_documented_entries(built):
    base, _ = built
    engagement = load_engagement(base / verify.WORKSPACE)
    assert engagement.rules_of_engagement.allowed_assets == ["127.0.0.1", "192.0.2.10", "domain:app.example.test"]
    assert engagement.guided_workflow.selected_target == "127.0.0.1"
    assert [(node.name, node.address) for node in engagement.execution_nodes] == [("node-01", "192.0.2.20")]
    assert {asset.address for asset in engagement.attack_surface.assets} <= {"127.0.0.1", "192.0.2.10"}
    assert [(finding.title, finding.severity.value) for finding in engagement.findings] == [
        ("Git metadata exposed on the lab web server", "Medium")]


def test_every_scanned_port_came_from_the_script(built):
    base, state = built
    ports = state["ports"]
    own = {ports["open"], *ports["closed"]}
    assert len(own) == 3 and verify.port_answers(ports["open"])
    jobs = LiveTools(base / verify.WORKSPACE).list(limit=None)
    assert sorted((job["tool"], job["action"], job["status"]) for job in jobs) == [
        ("nuclei", "import", "completed"), ("tcp-connect", "run", "completed"), ("tcp-connect", "run", "pending")]
    scans = [job for job in jobs if job["tool"] == "tcp-connect"]
    for job in scans:
        assert job["options"]["target"] == "127.0.0.1"
        assert set(job["options"]["ports"]) == own
    (done,) = [job for job in scans if job["status"] == "completed"]
    opened = {item["port"] for item in done["result"]["ports"] if item["state"] == "open"}
    assert opened == {ports["open"]}
    assert done["result"]["outcome"] == {"level": "amber", "headline": "1 open TCP port of 3 checked on 127.0.0.1."}


def test_teardown_leaves_nothing_behind(tmp_path):
    base = tmp_path / "lab"
    _build(base)
    try:
        url = urlsplit(verify.serve(base, 0, 0, "analyst-laptop"))
        state = verify.load_state(base)
        connection = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
        connection.request("GET", "/")
        response = connection.getresponse()
        location = urlsplit(response.getheader("location", ""))
        connection.close()
        assert response.status == 303 and location.port == state["ports"]["console"]
        connection = http.client.HTTPConnection(location.hostname, location.port, timeout=30)
        connection.request("GET", f"/?{location.query}")
        response = connection.getresponse()
        connection.close()
        assert response.status == 303 and response.getheader("set-cookie", "").startswith("redteam_session_")
    finally:
        report = verify.teardown(base)
    assert not any(line for line in report if "still" in line or "left alone" in line), report
    assert not base.exists() and list(tmp_path.iterdir()) == []
    for entry in state["processes"].values():
        identity = verify.process_identity(entry["pid"])
        assert identity is None or not identity[0] or identity[1] != entry["started"]
    for port in (state["ports"]["open"], state["ports"]["console"], state["ports"]["launcher"]):
        assert not verify.port_answers(port)
