"""The provisioner's trust rules: nothing is downloaded, unpacked or installed without a hash pinned in the repository."""
from __future__ import annotations

import hashlib
import re
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from ssh_fakes import NODE_DIR, load_node_tools

FIXTURES = Path(__file__).parent / "fixtures" / "node_tools"
ROOT = "/opt/redteam"
LOCK_LINE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9.+!_-]+(?: --hash=sha256:[0-9a-f]{64})+")


@pytest.fixture
def node_tools():
    return load_node_tools()


@pytest.fixture
def no_network(node_tools, monkeypatch):
    """The downloader, faked: every fetch is recorded and refused, so a test sees whether one was attempted."""
    calls: list[str] = []

    def urlopen(url, *args, **kwargs):
        calls.append(url)
        raise AssertionError(f"download attempted: {url}")

    monkeypatch.setattr(node_tools.urllib.request, "urlopen", urlopen)
    return calls


def write_pin(directory: Path, name: str, body: str) -> Path:
    path = directory / f"{name}.toml"
    path.write_text(f'[tool]\nname = "{name}"\n{body}', encoding="utf-8")
    return path


RELEASE = '''binary = "fakescan"
version = "1.0.0"
install = "{install}"
url = "https://example.invalid/fakescan_1.0.0_linux_amd64.tar.gz"
sha256 = "{sha256}"
version_args = ["--version"]
signature = "fakescan 1"
data = [{data}]
'''


@pytest.mark.parametrize("install", ["github-release", "script", "pip"])
def test_an_empty_pin_is_refused_by_the_reader_before_any_download(node_tools, no_network, tmp_path, install):
    write_pin(tmp_path, "fakescan", RELEASE.format(install=install, sha256="", data=""))
    with pytest.raises(ValueError, match="sha256 must be the 64 lowercase hex digits"):
        node_tools.load_pins(tmp_path, ROOT)
    assert no_network == []


def test_a_data_download_without_a_pin_is_refused_by_the_reader(node_tools, no_network, tmp_path):
    entry = '"fake-templates v2 under /opt/redteam/data/fake-templates (https://example.invalid/t.tar.gz)"'
    write_pin(tmp_path, "fakescan", RELEASE.format(install="github-release", sha256="c" * 64, data=entry))
    with pytest.raises(ValueError, match="fake-templates needs a pinned sha256"):
        node_tools.load_pins(tmp_path, ROOT)
    malformed = entry.replace(".tar.gz)", ".tar.gz, sha256 abc)")
    write_pin(tmp_path, "fakescan", RELEASE.format(install="github-release", sha256="c" * 64, data=malformed))
    with pytest.raises(ValueError, match="fake-templates needs a pinned sha256"):
        node_tools.load_pins(tmp_path, ROOT)
    assert no_network == []


def test_docker_needs_a_digest_and_apt_takes_no_sha(node_tools, tmp_path):
    image = '''binary = ""
version = "3.1"
install = "docker"
url = "https://example.invalid/fakeimage"
image = "ghcr.io/example/fakeimage:3.1"
digest = ""
'''
    write_pin(tmp_path, "fakeimage", image)
    with pytest.raises(ValueError, match="docker installs need digest"):
        node_tools.load_pins(tmp_path, ROOT)
    (tmp_path / "fakeimage.toml").unlink()
    write_pin(tmp_path, "fakeapt", RELEASE.format(install="apt", sha256="c" * 64, data="").replace("fakescan", "fakeapt"))
    with pytest.raises(ValueError, match="apt installs take no sha256"):
        node_tools.load_pins(tmp_path, ROOT)


def test_the_installer_refuses_an_unpinned_download_without_fetching(node_tools, no_network, tmp_path):
    pin = node_tools.load_pin(FIXTURES / "fakescan.toml", ROOT)
    installer = node_tools.Installer(tmp_path / "root", "")
    result = installer.install([replace(pin, sha256="", commands=())], with_docker=False)
    assert result.entries == [] and "no sha256 pinned" in result.failures[0]
    (data,) = pin.downloads
    with pytest.raises(ValueError, match="no sha256 pinned"):
        installer.data(replace(data, sha256=""))
    assert no_network == []
    assert not list((tmp_path / "root" / "cache").rglob("*.*"))


def test_a_wrong_hash_is_refused_and_nothing_is_kept(node_tools, tmp_path):
    source = tmp_path / "release.tar.gz"
    source.write_bytes(b"not what was pinned")
    destination = tmp_path / "cache" / "release.tar.gz"
    with pytest.raises(ValueError, match="is not the pinned"):
        node_tools.download(source.as_uri(), destination, "0" * 64, ("file",))
    assert not destination.exists() and not destination.with_name("release.tar.gz.part").exists()
    # A cached file that no longer matches its pin is fetched again, never reused.
    destination.write_bytes(b"tampered")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    assert node_tools.download(source.as_uri(), destination, digest, ("file",)) == digest
    assert destination.read_bytes() == source.read_bytes()


def test_shipped_locks_parse_and_every_line_carries_a_hash(node_tools):
    locks = sorted((NODE_DIR / "tools").glob("*.lock.txt"))
    assert locks, "no pip lock files shipped"
    pins = {pin.name: pin for pin in node_tools.load_pins(NODE_DIR / "tools", ROOT)}
    for lock in locks:
        lines = [line.strip() for line in lock.read_text(encoding="utf-8").splitlines()]
        requirements = [line for line in lines if line and not line.startswith("#")]
        assert requirements and all(LOCK_LINE.fullmatch(line) for line in requirements), lock.name
        entries = node_tools.parse_lock(lock.read_text(encoding="utf-8"))
        assert len(entries) == len(requirements)
        if lock.name.endswith(".build.lock.txt"):
            # Build tools for legacy setup.py sdists; they install as wheels before the tool's own lock.
            assert {"setuptools", "wheel"} <= set(entries), lock.name
            assert pins[lock.name.removesuffix(".build.lock.txt")].build_lock == lock
            continue
        pin = pins[lock.name.removesuffix(".lock.txt")]
        assert pin.install == "pip" and pin.lock == lock
        version, hashes = entries[node_tools.canonical(pin.package)]
        assert version == pin.version and pin.sha256 in hashes
    assert all(pin.lock is not None for pin in pins.values() if pin.install == "pip"), "a catalog pip tool has no lock"


def test_every_shipped_download_is_pinned(node_tools):
    for pin in node_tools.load_pins(NODE_DIR / "tools", ROOT):
        if pin.install in ("github-release", "script", "pip"):
            assert re.fullmatch(r"[0-9a-f]{64}", pin.sha256), pin.name
        if pin.install == "docker":
            assert re.fullmatch(r"sha256:[0-9a-f]{64}", pin.digest), pin.name
        for item in pin.downloads:
            assert re.fullmatch(r"[0-9a-f]{64}", item.sha256), item.name


@pytest.mark.parametrize("line", [
    "requests==2.32.3",
    "requests>=2 --hash=sha256:" + "a" * 64,
    "requests==2.32.3 --hash=sha256:abc",
    "requests==2.32.3 --hash=md5:" + "a" * 32,
    "-e git+https://example.invalid/x#egg=x",
    "--index-url https://example.invalid/simple",
])
def test_a_lock_line_without_a_full_hash_is_refused(node_tools, line):
    with pytest.raises(ValueError, match="lock line 1"):
        node_tools.parse_lock(line + "\n")


def test_a_lock_that_does_not_pin_the_tool_is_refused(node_tools, tmp_path):
    body = RELEASE.format(install="pip", sha256="e" * 64, data="").replace(
        "https://example.invalid/fakescan_1.0.0_linux_amd64.tar.gz", "https://pypi.org/project/FakePip/1.0.0/")
    write_pin(tmp_path, "fakepip", body.replace("fakescan", "fake-pip"))
    (tmp_path / "fakepip.lock.txt").write_text(f"fakepip==1.0.0 --hash=sha256:{'f' * 64}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="does not pin FakePip==1.0.0"):
        node_tools.load_pins(tmp_path, ROOT)
    (tmp_path / "fakepip.lock.txt").write_text(f"fakepip==1.0.0 --hash=sha256:{'e' * 64}\n", encoding="utf-8")
    (pin,) = node_tools.load_pins(tmp_path, ROOT)
    assert pin.lock == tmp_path / "fakepip.lock.txt"


def _pip_lab(node_tools, monkeypatch, tmp_path):
    calls: list[list[str]] = []

    def run(argv, **kwargs):
        calls.append([str(item) for item in argv])
        if argv[1:3] == ["-m", "venv"]:
            (Path(argv[3]) / "bin").mkdir(parents=True)
            (Path(argv[3]) / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages").mkdir(parents=True)
            (Path(argv[3]) / "bin" / "python").write_text("", encoding="utf-8")
        elif "install" in argv:
            (Path(argv[0]).parent / "fake-pip").write_text("#!/bin/sh\n", encoding="utf-8")
        return None

    monkeypatch.setattr(node_tools, "run", run)
    monkeypatch.setattr(node_tools, "place", lambda link, target, wrapper: link.write_bytes(target.read_bytes()))
    monkeypatch.setattr(node_tools.Installer, "verify", lambda self, pin, link: None)
    monkeypatch.setattr(node_tools.Installer, "capture_help", lambda self, pin: None)
    return calls


def test_pip_tools_install_only_from_their_lock_with_hashes_required(node_tools, monkeypatch, tmp_path):
    calls = _pip_lab(node_tools, monkeypatch, tmp_path)
    lock = tmp_path / "fakepip.lock.txt"
    lock.write_text(f"fakepip==5.4.0 --hash=sha256:{'e' * 64}\r\n", encoding="utf-8", newline="")
    pin = replace(node_tools.load_pin(FIXTURES / "fakepip.toml", ROOT), lock=lock)
    installer = node_tools.Installer(tmp_path / "root", "")
    result = installer.install([pin], with_docker=False)
    assert result.failures == []
    venv, pip = calls
    assert venv[1:3] == ["-m", "venv"]
    assert pip[1:] == ["install", "--disable-pip-version-check", "--no-input", "-q", "--require-hashes",
                       "--no-deps", "--no-build-isolation", "-r", str(lock)]
    # Recorded with LF endings, so a CRLF checkout records the same value as the repository's file.
    assert result.entries[0]["source_sha256"] == hashlib.sha256(f"fakepip==5.4.0 --hash=sha256:{'e' * 64}\n".encode()).hexdigest()
    # The same lock reuses the venv; a changed lock rebuilds it from nothing.
    installer.install([pin], with_docker=False)
    assert len(calls) == 2
    stale = tmp_path / "root" / "venvs" / "fakepip" / "lib" / "unpinned.py"
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text("", encoding="utf-8")
    lock.write_text(f"fakepip==5.4.0 --hash=sha256:{'e' * 64} --hash=sha256:{'f' * 64}\n", encoding="utf-8")
    assert installer.install([pin], with_docker=False).failures == []
    assert len(calls) == 4 and not stale.exists()


def test_sdists_build_against_hash_pinned_build_tools_installed_first(node_tools, monkeypatch, tmp_path):
    calls = _pip_lab(node_tools, monkeypatch, tmp_path)
    write_pin(tmp_path, "fakepip", (FIXTURES / "fakepip.toml").read_text(encoding="utf-8").split("\n", 2)[2])
    lock, build = tmp_path / "fakepip.lock.txt", tmp_path / "fakepip.build.lock.txt"
    lock.write_text(f"FakePip==5.4.0 --hash=sha256:{'e' * 64}\nsqlitedict==2.1.0 --hash=sha256:{'1' * 64}\n", encoding="utf-8")
    build.write_text(f"setuptools==84.2.1 --hash=sha256:{'2' * 64}\nwheel==0.48.0 --hash=sha256:{'3' * 64}\n", encoding="utf-8")
    (pin,) = node_tools.load_pins(tmp_path, ROOT)
    assert pin.lock == lock and pin.build_lock == build
    installer = node_tools.Installer(tmp_path / "root", "")
    result = installer.install([pin], with_docker=False)
    assert result.failures == []
    venv, tools, rest = calls
    common = ["install", "--disable-pip-version-check", "--no-input", "-q", "--require-hashes"]
    assert venv[1:3] == ["-m", "venv"]
    assert tools[1:] == [*common, "--only-binary=:all:", "-r", str(build)]
    assert rest[1:] == [*common, "--no-deps", "--no-build-isolation", "-r", str(lock)]
    assert tools[0] == rest[0]  # both into the tool's own venv
    texts = [path.read_bytes().replace(b"\r\n", b"\n") for path in (lock, build)]
    assert result.entries[0]["source_sha256"] == hashlib.sha256(b"\0".join(texts)).hexdigest()
    # A changed build lock alone rebuilds the venv.
    build.write_text(f"setuptools==84.2.1 --hash=sha256:{'4' * 64}\nwheel==0.48.0 --hash=sha256:{'3' * 64}\n", encoding="utf-8")
    assert installer.install([pin], with_docker=False).failures == []
    assert len(calls) == 6
    build.write_text("setuptools>=60\n", encoding="utf-8")
    with pytest.raises(ValueError, match="lock line 1"):
        node_tools.load_pins(tmp_path, ROOT)


def test_a_stand_in_replaces_a_package_the_lock_leaves_out(node_tools, monkeypatch, tmp_path):
    calls = _pip_lab(node_tools, monkeypatch, tmp_path)
    write_pin(tmp_path, "fakepip", (FIXTURES / "fakepip.toml").read_text(encoding="utf-8").split("\n", 2)[2]
              + 'stand_ins = ["sqlitedict"]\n')
    lock, stand_in = tmp_path / "fakepip.lock.txt", tmp_path / "fakepip.sqlitedict.py"
    lock.write_text(f"FakePip==5.4.0 --hash=sha256:{'e' * 64}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="needs fakepip.sqlitedict.py"):
        node_tools.load_pins(tmp_path, ROOT)
    stand_in.write_text("class SqliteDict: ...\n", encoding="utf-8")
    (pin,) = node_tools.load_pins(tmp_path, ROOT)
    site = (tmp_path / "root" / "venvs" / "fakepip" / "lib"
            / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages")
    installer = node_tools.Installer(tmp_path / "root", "")
    result = installer.install([pin], with_docker=False)
    assert result.failures == [] and (site / "sqlitedict.py").read_bytes() == stand_in.read_bytes()
    assert result.entries[0]["source_sha256"] == hashlib.sha256(lock.read_bytes() + b"\0" + stand_in.read_bytes()).hexdigest()
    # A changed stand-in rebuilds the venv, as a changed lock does.
    stand_in.write_text("class SqliteDict: pass\n", encoding="utf-8")
    assert installer.install([pin], with_docker=False).failures == []
    assert len(calls) == 4 and (site / "sqlitedict.py").read_bytes() == stand_in.read_bytes()
    lock.write_text(f"FakePip==5.4.0 --hash=sha256:{'e' * 64}\nsqlitedict==2.1.0 --hash=sha256:{'1' * 64}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="installs sqlitedict, which stand_ins replaces"):
        node_tools.load_pins(tmp_path, ROOT)


def test_a_pip_tool_without_a_lock_is_refused_before_a_venv_is_made(node_tools, monkeypatch, tmp_path):
    calls = _pip_lab(node_tools, monkeypatch, tmp_path)
    pin = node_tools.load_pin(FIXTURES / "fakepip.toml", ROOT)
    assert pin.lock is None
    result = node_tools.Installer(tmp_path / "root", "").install([pin], with_docker=False)
    assert result.entries == [] and "no hash lock fakepip.lock.txt" in result.failures[0]
    assert calls == []


def test_a_pin_with_after_installs_after_the_pins_without_one(node_tools, tmp_path):
    body = RELEASE.format(install="github-release", sha256="0" * 64, data="")
    write_pin(tmp_path, "aaa", body.replace("fakescan", "aaa").replace('signature = "aaa 1"', 'signature = "aaa 1"') + 'after = "zzz"\n')
    write_pin(tmp_path, "zzz", body.replace("fakescan", "zzz"))
    write_pin(tmp_path, "mmm", body.replace("fakescan", "mmm"))
    assert [pin.name for pin in node_tools.load_pins(tmp_path, ROOT)] == ["mmm", "zzz", "aaa"]


def test_after_must_name_an_existing_pin(node_tools, tmp_path):
    body = RELEASE.format(install="github-release", sha256="0" * 64, data="")
    write_pin(tmp_path, "aaa", body.replace("fakescan", "aaa") + 'after = "ghost"\n')
    with pytest.raises(ValueError, match="after names no pin"):
        node_tools.load_pins(tmp_path, ROOT)


def test_the_ghidra_pin_waits_for_the_jdk_and_pins_its_hash(node_tools):
    pins = {pin.name: pin for pin in node_tools.load_pins(NODE_DIR / "tools", ROOT)}
    assert pins["ghidra"].after == "openjdk-25-jdk-headless" and pins["openjdk-25-jdk-headless"].binary == "java"
    assert len(pins["ghidra"].sha256) == 64 and pins["ghidra"].binary == "analyzeHeadless"
