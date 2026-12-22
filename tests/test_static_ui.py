"""The console serves only the built UI: index.html with its CSP and the files directly under assets/."""
import hashlib
import http.client
import importlib
import json
import re
import shutil
import sys
import threading
import zipfile
from contextlib import contextmanager
from pathlib import Path

import pytest

from redteam_ai_toolkit import web
from redteam_ai_toolkit.approvals import ApprovalRequest, ApprovalStatus
from redteam_ai_toolkit.models import Engagement
from redteam_ai_toolkit.storage import load_engagement, save_engagement

ROOT = Path(__file__).resolve().parents[1]
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


@pytest.fixture
def dist(tmp_path):
    folder = tmp_path / "dist"
    (folder / "assets").mkdir(parents=True)
    (folder / "index.html").write_text('<!doctype html><script type="module" src="/assets/index-abc123.js"></script>',
                                       encoding="utf-8")
    (folder / "assets" / "index-abc123.js").write_text("console.log('ui')", encoding="utf-8")
    (folder / "assets" / "index-def456.css").write_text("body{}", encoding="utf-8")
    (folder / "assets" / "logo-1a2b.svg").write_text("<svg/>", encoding="utf-8")
    (folder / "assets" / "index-abc123.js.map").write_text("{}", encoding="utf-8")
    (folder / "assets" / "nested").mkdir()
    (folder / "assets" / "nested" / "inner.js").write_text("x", encoding="utf-8")
    (folder / "build-info.json").write_text("{}", encoding="utf-8")
    (folder / "THIRD_PARTY_NOTICES.txt").write_text("MIT", encoding="utf-8")
    (tmp_path / "secret.js").write_text("outside", encoding="utf-8")
    return folder


@contextmanager
def console(workspace, static_dir):
    save_engagement(workspace, Engagement("Static", "Avery"))
    server = web.create_server(workspace, "127.0.0.1", 0, static_dir=static_dir)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)


def get(server, path, token=True, host=None):
    port = server.server_address[1]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {"Host": host or f"127.0.0.1:{port}"}
        if token:
            headers["X-RedTeam-Token"] = server.session_token
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
    finally:
        connection.close()


def test_index_is_served_with_the_csp_and_no_store(tmp_path, dist):
    with console(tmp_path / "workspace", dist) as server:
        status, headers, body = get(server, "/")
        assert status == 200 and b"/assets/index-abc123.js" in body
        assert headers["content-security-policy"] == CSP
        assert headers["cache-control"] == "no-store"
        assert headers["content-type"] == "text/html; charset=utf-8"
        assert headers["x-content-type-options"] == "nosniff"
        assert get(server, "/", token=False)[0] == 401
        assert get(server, "/", host="rebind.example:80")[0] == 400


def test_screen_paths_serve_the_page_for_deep_links_and_reloads(tmp_path, dist):
    with console(tmp_path / "workspace", dist) as server:
        for path in ("/scope", "/runs/RUN-0001", "/settings", "/goals", "/planner", "/worker"):
            status, headers, body = get(server, path)
            assert status == 200 and b"/assets/index-abc123.js" in body
            assert headers["content-security-policy"] == CSP
            assert headers["cache-control"] == "no-store"
        assert get(server, "/scope", token=False)[0] == 401
        assert get(server, "/api/no-such-route")[0] == 404
        assert get(server, "/favicon.ico")[0] == 404


def test_oversight_reads_recorded_status_without_exposing_work_details(tmp_path, dist, monkeypatch):
    workspace = tmp_path / "workspace"

    def unexpected_planning(*args, **kwargs):
        pytest.fail("The oversight request invoked the engagement planner.")

    monkeypatch.setattr(web.AttackPathPlanner, "plan", unexpected_planning)
    with console(workspace, dist) as server:
        engagement = load_engagement(workspace)
        engagement.guided_workflow.objective = "private-objective"
        engagement.approval_requests.append(ApprovalRequest(
            "private-approval", "private-node", "private-command", "private-operator", "caution", "",
            status=ApprovalStatus.DENIED,
        ))
        engagement.audit_log.extend([
            {"action": "private-event", "timestamp": "private-date", "details": {}},
            {"action": "workflow-command", "timestamp": "2026-01-01T00:00:00+00:00",
             "details": {"command": "/objective private-objective"}},
            {"action": "autonomy-denied", "timestamp": "private-date", "actor": "private-operator",
             "details": {"reason": "private-reason"}},
            {"action": "workflow-command", "timestamp": "", "details": {"command": "/review-evidence"}},
        ])
        save_engagement(workspace, engagement)
        run = workspace / "tool-runs" / "example" / "run.json"
        run.parent.mkdir(parents=True)
        run.write_text(json.dumps({
            "status": "completed", "targets": ["private-target"],
            "result": {"outcome": {"level": "green", "headline": "private-headline"}},
        }), encoding="utf-8")
        before = {p: p.read_bytes() for p in workspace.rglob("*") if p.is_file()}

        assert get(server, "/api/oversight", token=False)[0] == 401
        status, _, body = get(server, "/api/oversight")
        assert status == 200
        assert b"private-" not in body
        assert json.loads(body) == {
            "objective_recorded": True,
            "approvals": ["denied"],
            "runs": [{"status": "completed", "outcome": "green"}],
            "audit_log": [
                {"seq": 2, "action": "chat-workflow-objective", "timestamp": "2026-01-01T00:00:00+00:00", "details": {}},
                {"seq": 3, "action": "autonomy-denied", "timestamp": "", "details": {}},
                {"seq": 4, "action": "workflow-command", "timestamp": "", "details": {"command": "/review-evidence"}},
            ],
        }
        assert {p: p.read_bytes() for p in workspace.rglob("*") if p.is_file()} == before


def test_assets_are_served_with_long_cache_and_their_content_type(tmp_path, dist):
    with console(tmp_path / "workspace", dist) as server:
        for name, kind in (("index-abc123.js", "text/javascript; charset=utf-8"),
                           ("index-def456.css", "text/css; charset=utf-8"), ("logo-1a2b.svg", "image/svg+xml")):
            status, headers, body = get(server, f"/assets/{name}")
            assert status == 200, name
            assert headers["content-type"] == kind
            assert headers["cache-control"] == "private, max-age=31536000, immutable"
            assert headers["x-content-type-options"] == "nosniff"
            assert body == (dist / "assets" / name).read_bytes()


def test_an_asset_without_the_token_or_from_another_host_is_refused(tmp_path, dist):
    with console(tmp_path / "workspace", dist) as server:
        assert get(server, "/assets/index-abc123.js", token=False)[0] == 401
        assert get(server, "/assets/index-abc123.js", host="evil.example:1")[0] == 400


@pytest.mark.parametrize("path", [
    "/assets/../index.html", "/assets/..%2fbuild-info.json", "/assets/%2e%2e/secret.js", "/assets/../../secret.js",
    "/assets//etc/passwd", "/assets/C:/Windows/win.ini", "/assets/C:%5CWindows%5Cwin.ini", "/assets/nested/inner.js",
    "/assets/.hidden.js", "/assets/index-abc123.js.map", "/assets/", "/assets/missing.js",
    "/static/dist/index.html", "/static/app.js", "/static/app.css", "/build-info.json", "/THIRD_PARTY_NOTICES.txt",
    "/index.html",
])
def test_nothing_else_under_static_is_reachable(tmp_path, dist, path):
    with console(tmp_path / "workspace", dist) as server:
        status, _, body = get(server, path)
        assert status == 404, (path, body[:80])


def test_an_absolute_path_is_refused(tmp_path, dist):
    with console(tmp_path / "workspace", dist) as server:
        assert get(server, "/assets/" + str(tmp_path / "secret.js"))[0] == 404


def test_missing_build_answers_503_not_a_stale_page(tmp_path):
    with console(tmp_path / "workspace", tmp_path / "no-dist") as server:
        status, _, body = get(server, "/")
        assert status == 503 and b"npm run build" in body


def test_the_old_inline_page_is_gone():
    assert not any(hasattr(web, name) for name in ("INDEX_HTML", "APP_CSS", "APP_JS"))


def test_pyproject_ships_static_dist_and_the_node_files():
    import tomllib

    setuptools = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]
    assert setuptools["package-data"]["redteam_ai_toolkit"] == ["static/dist/**/*", "ghidra_scripts/*.java"]
    assert setuptools["package-data"]["redteam_ai_toolkit.node"] == ["node_manifest.toml", "provision.sh", "tools/*"]
    assert setuptools["package-dir"]["redteam_ai_toolkit.node"] == "packaging/node"
    # Every source package is listed, or its modules would silently miss the wheel.
    packages = {".".join(path.parent.relative_to(ROOT / "src").parts)
                for path in (ROOT / "src" / "redteam_ai_toolkit").rglob("__init__.py")}
    assert packages <= set(setuptools["packages"])


def test_verify_release_requires_index_and_node_files_in_the_wheel(tmp_path):
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        verify = importlib.import_module("verify_release")
    finally:
        sys.path.remove(str(ROOT / "scripts"))
    expected = {"redteam_ai_toolkit/static/dist/index.html": b"<html>",
                "redteam_ai_toolkit/node/node_manifest.toml": b"format = 1\n",
                "redteam_ai_toolkit/node/provision.sh": b"#!/bin/sh\n", "redteam_ai_toolkit/web.py": b"code"}
    complete = tmp_path / "complete.whl"
    with zipfile.ZipFile(complete, "w") as wheel:
        for name, data in expected.items():
            wheel.writestr(name, data)
    with zipfile.ZipFile(complete) as wheel:
        verify.check_wheel(wheel, expected, "complete")
    for missing in ("redteam_ai_toolkit/static/dist/index.html", "redteam_ai_toolkit/node/provision.sh"):
        partial = tmp_path / "partial.whl"
        with zipfile.ZipFile(partial, "w") as wheel:
            for name, data in expected.items():
                if name != missing:
                    wheel.writestr(name, data)
        with zipfile.ZipFile(partial) as wheel, pytest.raises(ValueError, match="missing"):
            verify.check_wheel(wheel, expected, "partial")
    root = tmp_path / "tree"
    (root / "src" / "redteam_ai_toolkit").mkdir(parents=True)
    (root / "src" / "redteam_ai_toolkit" / "web.py").write_bytes(b"code")
    (root / "packaging" / "node").mkdir(parents=True)
    (root / "packaging" / "node" / "node_manifest.toml").write_bytes(b"format = 1\n")
    (root / "packaging" / "node" / "provision.sh").write_bytes(b"#!/bin/sh\n")
    with pytest.raises(ValueError, match="not built"):
        verify.expected_files(root)
    (root / "src" / "redteam_ai_toolkit" / "static" / "dist").mkdir(parents=True)
    (root / "src" / "redteam_ai_toolkit" / "static" / "dist" / "index.html").write_bytes(b"<html>")
    assert verify.expected_files(root) == expected


def ui_sources_sha256(ui_dir: Path) -> tuple[str, int]:
    """Recompute ui/scripts/build-info.mjs: sorted posix paths, each as path NUL LF-normalised bytes NUL."""
    files = [path for path in (ui_dir / "src").rglob("*") if path.is_file()]
    files += [ui_dir / "package.json", ui_dir / "package-lock.json", ui_dir / "vite.config.ts"]
    named = sorted((path.relative_to(ui_dir).as_posix(), path) for path in files)
    digest = hashlib.sha256()
    for name, path in named:
        digest.update(name.encode("latin1") + b"\0" + path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return digest.hexdigest(), len(named)


def copy_ui_sources(target: Path) -> Path:
    ui = ROOT / "ui"
    shutil.copytree(ui / "src", target / "src")
    for name in ("package.json", "package-lock.json", "vite.config.ts"):
        shutil.copy2(ui / name, target / name)
    return target


def test_committed_dist_was_built_from_the_committed_ui_sources():
    info = json.loads((ROOT / "src" / "redteam_ai_toolkit" / "static" / "dist" / "build-info.json").read_text("utf-8"))
    digest, count = ui_sources_sha256(ROOT / "ui")
    assert (info["sourcesSha256"], info["fileCount"]) == (digest, count), "dist is stale: run npm run build in ui/"


def test_the_sources_hash_changes_when_one_byte_of_a_source_changes(tmp_path):
    copy = copy_ui_sources(tmp_path / "ui")
    before = ui_sources_sha256(copy)
    assert before == ui_sources_sha256(ROOT / "ui")
    with (copy / "package.json").open("ab") as handle:
        handle.write(b" ")
    assert ui_sources_sha256(copy)[0] != before[0]


def test_index_html_has_no_inline_style_handler_or_script_body():
    html = (ROOT / "src" / "redteam_ai_toolkit" / "static" / "dist" / "index.html").read_text("utf-8")
    assert not re.search(r"\sstyle\s*=", html, re.IGNORECASE), "inline style= attribute (CSP style-src 'self')"
    assert not re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE), "inline on*= handler (CSP script-src 'self')"
    bodies = re.findall(r"<script\b[^>]*>(.*?)</script>", html, re.IGNORECASE | re.DOTALL)
    assert all(not body.strip() for body in bodies), "inline script body"
