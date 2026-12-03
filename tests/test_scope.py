import socket

import pytest

from redteam_ai_toolkit import scope
from redteam_ai_toolkit.adapters.base import Field, FieldKind, normalize_field
from redteam_ai_toolkit.admin import AdminAuthority
from redteam_ai_toolkit.live_tools import LiveTools
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.scope import Target, TargetKind
from redteam_ai_toolkit.storage import save_engagement

ALLOWED = [
    "198.51.100.0/25", "domain:lab.example.com", "path:/srv/repos", "path:C:\\lab\\repos", "image:registry.lab/app",
    "aws:123456789012", "ad:corp.lab.example", "k8s-node:worker-1",
]


@pytest.mark.parametrize(("kind", "value", "expected"), [
    (TargetKind.IP, "198.51.100.5", True),
    (TargetKind.IP, "198.51.100.200", False),
    (TargetKind.CIDR, "198.51.100.0/28", True),
    (TargetKind.CIDR, "198.51.100.0/24", False),
    (TargetKind.DOMAIN, "api.lab.example.com", True),
    (TargetKind.DOMAIN, "notlab.example.com", False),
    (TargetKind.PATH, "/srv/repos/app", True),
    (TargetKind.PATH, "/srv/other", False),
    (TargetKind.PATH, "c:\\LAB\\repos\\app", True),
    (TargetKind.IMAGE, "registry.lab/app:1.2", True),
    (TargetKind.IMAGE, "registry.lab/app-other:1.2", False),
    (TargetKind.AWS, "123456789012", True),
    (TargetKind.AWS, "210987654321", False),
    (TargetKind.AD, "corp.lab.example", True),
    (TargetKind.K8S_NODE, "worker-1", True),
])
def test_scope_kinds_match_only_own_kind(kind, value, expected):
    target = scope.make_target(kind, value)
    assert scope.in_scope(target, ALLOWED) is expected
    # Each entry authorizes only its own kind; network entries cover ip and cidr targets.
    own = {kind, TargetKind.CIDR} if kind in {TargetKind.IP, TargetKind.CIDR} else {kind}
    for entry in ALLOWED:
        if scope.parse_entry(entry).kind not in own:
            assert not scope.in_scope(target, [entry]), entry
    assert not scope.in_scope(Target(TargetKind.DOMAIN, "corp.lab.example"), ["ad:corp.lab.example"])
    assert not scope.in_scope(Target(TargetKind.IP, "198.51.100.5"), ["domain:198.51.100.5", "path:/198.51.100.5"])


def test_cidr_targets_are_blocked_by_any_overlap():
    target = scope.make_target(TargetKind.CIDR, "198.51.100.0/28")
    assert scope.in_scope(target, ALLOWED)
    assert scope.is_blocked(target, ["198.51.100.9/32"])
    assert not scope.is_blocked(target, ["198.51.100.16/28", "credential dumping"])
    with pytest.raises(PermissionError, match="blocklisted"):
        scope.check(target, ALLOWED, ["198.51.100.9"])


def test_hostnames_never_resolved(tmp_path, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("A hostname was resolved.")

    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, name, refuse)
    engagement = Engagement("Scope", "Avery", admin_authority=AdminAuthority(admin_name="Avery"))
    engagement.agent_controls.allow_tool_execution = True
    engagement.agent_controls.allow_network_actions = True
    engagement.rules_of_engagement.allowed_assets = ["127.0.0.1/32", "domain:lab.example.com", "lab.example.com"]
    save_engagement(tmp_path, engagement)
    runtime = LiveTools(tmp_path)
    # A bare hostname is not a network entry and is never looked up to become one.
    assert scope.parse_entry("lab.example.com") is None
    assert scope.in_scope(Target(TargetKind.DOMAIN, "www.lab.example.com"), engagement.rules_of_engagement.allowed_assets)
    value, targets = normalize_field(Field("domain", FieldKind.DOMAIN, "Domain"), "WWW.Lab.Example.com.", engagement, runtime)
    assert value == "www.lab.example.com" and targets == [Target(TargetKind.DOMAIN, "www.lab.example.com")]
    for tool, target in [("tcp-connect", "lab.example.com"), ("http-inspect", "http://lab.example.com"),
                         ("tls-inspect", "lab.example.com"), ("nmap", "lab.example.com")]:
        with pytest.raises(ValueError):
            runtime.prepare(tool, target=target)
    assert not (tmp_path / "tool-runs").exists()
