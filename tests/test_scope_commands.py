"""Typed scope commands from the console and the scope card: any scope.py kind, refused with the parser's reason."""
import socket

import pytest

from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement
from redteam_ai_toolkit.web import set_freeze_state, workflow_command
from redteam_ai_toolkit.workflow_actions import save_workflow_card


@pytest.fixture
def workspace(tmp_path):
    engagement = Engagement("Scope commands", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.rules_of_engagement.allowed_assets = ["203.0.113.0/24"]
    save_engagement(tmp_path, engagement)
    return tmp_path


def scope_of(workspace):
    engagement = load_engagement(workspace)
    return engagement.rules_of_engagement.allowed_assets, engagement.agent_controls.blocklist


@pytest.mark.parametrize("entry, stored", [
    ("192.0.2.7", "192.0.2.7"),
    ("192.0.2.0/28", "192.0.2.0/28"),
    ("domain:Lab.Example.com.", "domain:lab.example.com"),
    ("path:/srv/app", "path:/srv/app"),
    ("image:ghcr.io/acme/web:1.2", "image:ghcr.io/acme/web:1.2"),
    ("aws:123456789012", "aws:123456789012"),
    ("ad:corp.lab.example", "ad:corp.lab.example"),
    ("k8s-node:Worker-1", "k8s-node:worker-1"),
])
def test_every_entry_kind_is_added_and_removed(workspace, entry, stored):
    for add, remove in (("/allow", "/remove-allow"), ("/add-target", "/remove-target"), ("/block", "/remove-block")):
        answer = workflow_command(workspace, f"{add} {entry}")
        assert answer["ok"] is True, answer
        listed = scope_of(workspace)[1 if add == "/block" else 0]
        assert stored in listed and answer["engagement"]["name"] == "Scope commands" and "workflow" in answer
        assert workflow_command(workspace, f"{add} {entry}")["ok"] is True  # repeating it adds nothing
        assert scope_of(workspace)[1 if add == "/block" else 0].count(stored) == 1
        assert workflow_command(workspace, f"{remove} {entry}")["ok"] is True
        assert stored not in scope_of(workspace)[1 if add == "/block" else 0]
    assert load_engagement(workspace).audit_log[-1]["action"] == "scope-command"


@pytest.mark.parametrize("entry, reason", [
    ("lab.example.com", "Use a literal IP network in CIDR form"),
    ("domain:bad_name", "Use a DNS domain name"),
    ("path:relative/dir", "Use an absolute path"),
    ("aws:12345", "Invalid aws target"),
    ("224.0.0.1", "multicast"),
    ("", "An empty entry is not a scope entry"),
])
def test_refused_entries_answer_ok_false_with_the_parsers_reason(workspace, entry, reason, monkeypatch):
    def no_dns(*args, **kwargs):
        raise AssertionError("a scope command must never resolve a name")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    monkeypatch.setattr(socket, "gethostbyname", no_dns)
    before = load_engagement(workspace).to_json()
    for command in ("/add-target", "/allow", "/block", "/remove-allow"):
        answer = workflow_command(workspace, f"{command} {entry}".strip())
        assert answer == {"ok": False, "message": answer["message"]} and reason in answer["message"], answer
    if entry == "lab.example.com":
        assert "domain:" in answer["message"]
    assert load_engagement(workspace).to_json() == before


def test_add_target_sets_the_working_target_and_never_overrides_a_block(workspace):
    assert workflow_command(workspace, "/block 203.0.113.0/28")["ok"]
    answer = workflow_command(workspace, "/add-target 203.0.113.5")
    assert answer == {"ok": False, "message": "203.0.113.5 is blocklisted; remove the block before authorizing it."}
    answer = workflow_command(workspace, "/add-target 203.0.113.50")
    assert answer["ok"] and load_engagement(workspace).guided_workflow.selected_target == "203.0.113.50"
    assert any(asset.address == "203.0.113.50" for asset in load_engagement(workspace).attack_surface.assets)
    assert workflow_command(workspace, "/allow 203.0.113.60")["ok"]
    assert load_engagement(workspace).guided_workflow.selected_target == "203.0.113.50"  # /allow keeps the working target
    assert workflow_command(workspace, "/remove-target 203.0.113.50/32")["ok"]  # one entry, either spelling
    assert load_engagement(workspace).guided_workflow.selected_target == ""
    answer = workflow_command(workspace, "/remove-allow 203.0.113.99")
    assert answer == {"ok": False, "message": "203.0.113.99 is not in the authorized scope."}


def test_scope_commands_need_the_admin_and_an_active_engagement(workspace):
    engagement = load_engagement(workspace)
    engagement.admin_authority.admin_name = "Someone else"
    save_engagement(workspace, engagement)
    with pytest.raises(PermissionError, match="Admin authority"):
        workflow_command(workspace, "/allow 192.0.2.1")
    engagement.admin_authority.admin_name = "Avery"
    save_engagement(workspace, engagement)
    set_freeze_state(workspace, frozen=True)
    with pytest.raises(PermissionError, match="Freeze/Stop"):
        workflow_command(workspace, "/allow 192.0.2.1")
    assert "192.0.2.1" not in scope_of(workspace)[0]


def test_scope_card_takes_typed_entries_the_same_way(workspace):
    result = save_workflow_card(workspace, {"kind": "scope", "fields": {"objective": "", "target": "domain:lab.example.com"}})
    assert "saved" in result["message"]
    assert "domain:lab.example.com" in scope_of(workspace)[0]
    save_workflow_card(workspace, {"kind": "scope", "fields": {"objective": "", "target": "203.0.113.9"}})
    assert load_engagement(workspace).guided_workflow.selected_target == "203.0.113.9"
    with pytest.raises(ValueError, match="Use a literal IP network in CIDR form"):
        save_workflow_card(workspace, {"kind": "scope", "fields": {"objective": "", "target": "lab.example.com"}})
    workflow_command(workspace, "/block image:ghcr.io/acme/web")
    with pytest.raises(ValueError, match="blocklisted"):
        save_workflow_card(workspace, {"kind": "scope", "fields": {"objective": "", "target": "image:ghcr.io/acme/web:2"}})
    assert "image:ghcr.io/acme/web:2" not in scope_of(workspace)[0]
