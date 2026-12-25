#!/usr/bin/env python3
"""Install the pinned node tools from packaging/node/tools/*.toml and write the node manifest.

Python 3.12 standard library only, run by provision.sh as root on Ubuntu 24.04 amd64.
`check` validates the pin files; `install` installs them and writes <root>/node_manifest.toml.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
import zipfile
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any

FORMAT = 1
INSTALLS = ("github-release", "apt", "pip", "script", "docker")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
BINARY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
SHA_RE = re.compile(r"[0-9a-f]{64}")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
IMAGE_RE = re.compile(r"[a-z0-9][a-z0-9._/-]*(?::[0-9]+)?(?:/[a-z0-9._-]+)*:[A-Za-z0-9._-]{1,128}")
MODULE_RE = re.compile(r"[a-z_][a-z0-9_]{0,63}")
PYPI_RE = re.compile(r"https://pypi\.org/project/([A-Za-z0-9._-]+)/")
DATA_DOWNLOAD_RE = re.compile(r"(?P<name>[A-Za-z0-9._-]+) (?P<version>v?[A-Za-z0-9._-]+) under (?P<path>/[^\s,(]+),? "
                              r"\((?P<url>https://[^)\s,]+)(?:,? sha256 (?P<sha256>[^)\s]+))?\)")
LOCK_LINE_RE = re.compile(r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<version>[A-Za-z0-9.+!_-]+)"
                          r"(?P<hashes>(?: --hash=sha256:[0-9a-f]{64})+)")
DATA_COMMAND_RE = re.compile(r"pulled by the provisioner with: (?P<commands>.+)$")
ARCHIVES = (".zip", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2")
MAX_DOWNLOAD = 2 * 1024 ** 3
MAX_HELP = 256 * 1024
PROBE_TIMEOUT = 60
MANIFEST_KEYS = ("name", "binary", "version", "install", "path", "link", "sha256", "link_sha256",
                 "source_sha256", "signature", "version_args", "image", "digest")
# Tools whose upstream bundle installs itself; the argv runs from the unpacked tree, the path is the result.
SCRIPTS = {"aws-cli": (["{tree}/aws/install", "-i", "{tree}/dist", "-b", "{tree}/bin", "--update"], "bin/aws")}
# Binaries started through a wrapper so they find their own files; extra arguments come first.
WRAPPERS = {"kube-bench": ["--config-dir", "{dir}/cfg"], "testssl.sh": [], "analyzeHeadless": []}
# Help for image tools runs inside the image.
IMAGE_HELP = {"owasp-zap": ["zap-baseline.py", "-h"]}


@dataclass(frozen=True)
class Data:
    name: str
    version: str
    path: str
    url: str
    sha256: str


@dataclass(frozen=True)
class Pin:
    name: str
    binary: str
    version: str
    install: str
    url: str
    sha256: str
    image: str
    digest: str
    version_args: tuple[str, ...]
    signature: str
    downloads: tuple[Data, ...] = ()
    commands: tuple[tuple[str, ...], ...] = ()
    notes: tuple[str, ...] = ()
    lock: Path | None = None
    build_lock: Path | None = None
    stand_ins: tuple[tuple[str, Path], ...] = ()  # (module, file) put where a package the lock leaves out would be
    after: str = ""  # a pin whose program this one's verification runs, so it installs only after that pin

    @property
    def package(self) -> str:
        match = PYPI_RE.match(self.url)
        return match.group(1) if match else self.name


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_lock(text: str) -> dict[str, tuple[str, frozenset[str]]]:
    """A pip lock: one `name==version --hash=sha256:<hex>...` line per distribution, comments and blanks aside."""
    entries: dict[str, tuple[str, frozenset[str]]] = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = LOCK_LINE_RE.fullmatch(line)
        if not match:
            raise ValueError(f"lock line {number} is not 'name==version --hash=sha256:<64 hex>'")
        name = canonical(match["name"])
        if name in entries:
            raise ValueError(f"lock lists {name} twice")
        entries[name] = (match["version"], frozenset(re.findall(r"[0-9a-f]{64}", match["hashes"])))
    if not entries:
        raise ValueError("lock is empty")
    return entries


@dataclass
class Result:
    entries: list[dict[str, Any]] = field(default_factory=list)
    data: list[dict[str, Any]] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)


def _under(path: str, root: PurePosixPath) -> bool:
    candidate = PurePosixPath(path)
    return candidate.is_absolute() and ".." not in candidate.parts and root in candidate.parents


def parse_data(binary: str, entries: list[Any], root: str) -> tuple[tuple[Data, ...], tuple[tuple[str, ...], ...], tuple[str, ...]]:
    """Free-text data entries: '<name> <version> under <path> (<url>, sha256 <hex>)' downloads, 'pulled by the provisioner
    with: <cmd>; <cmd>' commands run as the node user; anything else is a note for the operator."""
    downloads, commands, notes = [], [], []
    for entry in entries:
        if not isinstance(entry, str):
            raise ValueError("data entries are strings")
        if match := DATA_DOWNLOAD_RE.search(entry):
            if not _under(match["path"], PurePosixPath(root) / "data"):
                raise ValueError(f"data path {match['path']} is not under {root}/data")
            if not SHA_RE.fullmatch(match["sha256"] or ""):
                raise ValueError(f"data download {match['name']} needs a pinned sha256 of 64 lowercase hex digits")
            downloads.append(Data(match["name"], match["version"], match["path"], match["url"], match["sha256"]))
        elif match := DATA_COMMAND_RE.search(entry):
            for text in match["commands"].split(";"):
                argv = tuple(shlex.split(text))
                if not argv or argv[0] != binary:
                    raise ValueError(f"data command {text.strip()!r} does not start with {binary}")
                commands.append(argv)
        else:
            notes.append(entry)
    return tuple(downloads), tuple(commands), tuple(notes)


def load_pin(path: Path, root: str) -> Pin:
    tool = tomllib.loads(path.read_text(encoding="utf-8")).get("tool")
    if not isinstance(tool, dict):
        raise ValueError(f"{path.name}: no [tool] table")
    text = {key: tool.get(key, "") for key in ("name", "binary", "version", "install", "url", "sha256", "image",
                                                "digest", "signature")}
    if not all(isinstance(value, str) for value in text.values()):
        raise ValueError(f"{path.name}: string keys must be strings")
    if not NAME_RE.fullmatch(text["name"]) or path.stem != text["name"]:
        raise ValueError(f"{path.name}: name must match the file name and [a-z0-9._-]")
    if text["install"] not in INSTALLS:
        raise ValueError(f"{path.name}: install must be one of {', '.join(INSTALLS)}")
    if not re.fullmatch(r"[A-Za-z0-9._+~-]{1,64}", text["version"]):
        raise ValueError(f"{path.name}: version is missing or malformed")
    # Downloads are trusted only by a hash pinned here; apt checks the archive's signatures, docker the pinned digest.
    if text["install"] in ("apt", "docker"):
        if text["sha256"]:
            raise ValueError(f"{path.name}: {text['install']} installs take no sha256")
    elif not SHA_RE.fullmatch(text["sha256"]):
        raise ValueError(f"{path.name}: sha256 must be the 64 lowercase hex digits of the pinned download")
    if not text["url"].startswith("https://"):
        raise ValueError(f"{path.name}: url must be https")
    version_args = tool.get("version_args", [])
    if not isinstance(version_args, list) or not all(isinstance(item, str) for item in version_args):
        raise ValueError(f"{path.name}: version_args must be a list of strings")
    if text["install"] == "docker":
        if not IMAGE_RE.fullmatch(text["image"]):
            raise ValueError(f"{path.name}: docker installs need image = '<repository>:<tag>'")
        if not DIGEST_RE.fullmatch(text["digest"]):
            raise ValueError(f"{path.name}: docker installs need digest = 'sha256:<64 hex>'")
    if text["binary"] or text["install"] != "docker":
        if not BINARY_RE.fullmatch(text["binary"]):
            raise ValueError(f"{path.name}: binary must be an executable name")
        if not version_args or not text["signature"]:
            raise ValueError(f"{path.name}: a binary needs version_args and a signature")
        re.compile(text["signature"])
    downloads, commands, notes = parse_data(text["binary"], tool.get("data", []), root)
    after = tool.get("after", "")
    if not isinstance(after, str) or (after and not NAME_RE.fullmatch(after)):
        raise ValueError(f"{path.name}: after must name another pin")
    pin = Pin(**text, version_args=tuple(version_args), downloads=downloads, commands=commands, notes=notes, after=after)
    if pin.install == "pip":
        lock = path.with_name(f"{pin.name}.lock.txt")
        if lock.is_file():
            # The tool's own distribution must be the one the toml pins, at the pinned version.
            version, hashes = parse_lock(lock.read_text(encoding="utf-8")).get(canonical(pin.package), ("", frozenset()))
            if version != pin.version or pin.sha256 not in hashes:
                raise ValueError(f"{path.name}: {lock.name} does not pin {pin.package}=={pin.version} at the toml's sha256")
            pin = replace(pin, lock=lock)
            build = path.with_name(f"{pin.name}.build.lock.txt")
            if build.is_file():
                parse_lock(build.read_text(encoding="utf-8"))
                pin = replace(pin, build_lock=build)
            pin = replace(pin, stand_ins=load_stand_ins(path, pin.name, tool.get("stand_ins", []), lock))
    return pin


def load_stand_ins(path: Path, name: str, modules: Any, lock: Path) -> tuple[tuple[str, Path], ...]:
    """`stand_ins = ["<module>"]` names modules the tool imports but never needs here; <name>.<module>.py replaces each."""
    if not isinstance(modules, list) or not all(isinstance(item, str) and MODULE_RE.fullmatch(item) for item in modules):
        raise ValueError(f"{path.name}: stand_ins must be a list of module names")
    locked = parse_lock(lock.read_text(encoding="utf-8"))
    for module in modules:
        if canonical(module) in locked:
            raise ValueError(f"{path.name}: {lock.name} installs {module}, which stand_ins replaces")
        if not path.with_name(f"{name}.{module}.py").is_file():
            raise ValueError(f"{path.name}: stand_ins needs {name}.{module}.py beside it")
    return tuple((module, path.with_name(f"{name}.{module}.py")) for module in modules)


def load_pins(directory: Path, root: str) -> list[Pin]:
    pins, errors = [], []
    for path in sorted(directory.glob("*.toml")):
        try:
            pins.append(load_pin(path, root))
        except (ValueError, re.error, tomllib.TOMLDecodeError) as exc:
            errors.append(f"{path.name}: {exc}" if not str(exc).startswith(path.name) else str(exc))
    binaries = [pin.binary for pin in pins if pin.binary]
    if len(set(binaries)) != len(binaries) or "docker" in binaries:
        errors.append("two pins install the same binary, or a pin claims docker")
    names = {pin.name for pin in pins}
    errors += [f"{pin.name}.toml: after names no pin ({pin.after})" for pin in pins if pin.after and pin.after not in names]
    if errors:
        raise ValueError("Invalid tool pins:\n" + "\n".join(errors))
    # A pin that runs another pin's program (Ghidra needs the JDK) installs after every pin without an `after`.
    return sorted(pins, key=lambda pin: (bool(pin.after), pin.name))


# --- Writing the manifest -----------------------------------------------------------------------

def _toml(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml(item) for item in value) + "]"
    raise TypeError(f"no TOML form for {type(value).__name__}")


def dump_manifest(root: str, entries: list[dict[str, Any]], data: list[dict[str, Any]]) -> str:
    lines = ["# Written by packaging/node/node_tools.py on the node; the console's copy must match it exactly.",
             f"format = {FORMAT}", f"root = {_toml(root)}"]
    for entry in sorted(entries, key=lambda item: item["name"]):
        lines += ["", "[[tool]]", *(f"{key} = {_toml(entry[key])}" for key in MANIFEST_KEYS)]
    for item in sorted(data, key=lambda value: value["name"]):
        lines += ["", "[[data]]", *(f"{key} = {_toml(item[key])}" for key in ("name", "version", "path", "url", "sha256"))]
    return "\n".join(lines) + "\n"


# --- Installing ---------------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(argv: list[str], *, timeout: int = 1800, check: bool = True, **kwargs: Any) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                               timeout=timeout, check=False, **kwargs)
    if check and completed.returncode != 0:
        raise RuntimeError(f"{shlex.join(argv)} exited {completed.returncode}: {completed.stderr.strip()[-500:]}")
    return completed


def download(url: str, destination: Path, expected: str, schemes: tuple[str, ...] = ("https",)) -> str:
    """Fetch once into the cache; nothing is fetched without a pinned sha256, and the content must match it."""
    if not SHA_RE.fullmatch(expected):
        raise ValueError(f"refusing {url}: no sha256 pinned for it")
    if destination.is_file():
        if sha256_file(destination) == expected:
            return expected
        destination.unlink()
    if url.split(":", 1)[0] not in schemes:
        raise ValueError(f"refusing {url}: only {', '.join(schemes)} downloads")
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".part")
    digest, size = hashlib.sha256(), 0
    with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as handle:
        if response.geturl().split(":", 1)[0] not in schemes:
            raise ValueError(f"{url} redirected to a non-{'/'.join(schemes)} location")
        while chunk := response.read(1 << 20):
            size += len(chunk)
            if size > MAX_DOWNLOAD:
                raise ValueError(f"{url} is larger than {MAX_DOWNLOAD} bytes")
            digest.update(chunk)
            handle.write(chunk)
    actual = digest.hexdigest()
    if actual != expected:
        partial.unlink()
        raise ValueError(f"{url}: sha256 {actual} is not the pinned {expected}")
    partial.replace(destination)
    return actual


def unpack(archive: Path, directory: Path, binary: str) -> None:
    """Archives unpack without absolute paths, '..' or links leaving the tree; a bare file becomes `binary`."""
    directory.mkdir(parents=True, exist_ok=True)
    name = archive.name.lower()
    if name.endswith(".zip"):
        with zipfile.ZipFile(archive) as bundle:
            for info in bundle.infolist():
                member = PurePosixPath(info.filename)
                mode = info.external_attr >> 16
                if member.is_absolute() or ".." in member.parts or stat.S_ISLNK(mode):
                    raise ValueError(f"{archive.name}: unsafe member {info.filename}")
                target = directory.joinpath(*member.parts)
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with bundle.open(info) as source, target.open("wb") as handle:
                    shutil.copyfileobj(source, handle)
                if mode & 0o111:
                    target.chmod(0o755)
    elif name.endswith(ARCHIVES):
        with tarfile.open(archive) as bundle:
            bundle.extractall(directory, filter="data")
    else:
        shutil.copyfile(archive, directory / binary)
        (directory / binary).chmod(0o755)


def locate(tree: Path, binary: str) -> Path:
    found = sorted((path for path in tree.rglob(binary) if path.is_file()), key=lambda path: (len(path.parts), str(path)))
    if not found:
        raise ValueError(f"{binary} is not in the unpacked release")
    found[0].chmod(0o755)
    return found[0]


def place(link: Path, target: Path, wrapper_args: list[str] | None) -> None:
    """Put the program on the node PATH: a symlink, or a wrapper script that passes fixed arguments first."""
    if link.is_symlink() or link.exists():
        link.unlink()
    if wrapper_args is None:
        link.symlink_to(target)
        return
    words = shlex.join([str(target), *(item.format(dir=target.parent) for item in wrapper_args)])
    link.write_text(f'#!/bin/sh\n# Written by node_tools.py: runs the pinned program with its own files.\nexec {words} "$@"\n',
                    encoding="utf-8")
    link.chmod(0o755)


class Installer:
    def __init__(self, root: Path, run_user: str, schemes: tuple[str, ...] = ("https",)) -> None:
        self.root = root
        self.run_user = run_user
        self.schemes = schemes
        if run_user:
            import pwd  # POSIX only; the node is Ubuntu, the checks also run on the console

            self.home = pwd.getpwnam(run_user).pw_dir
        else:
            self.home = str(Path.home())

    def as_user(self, argv: list[str]) -> list[str]:
        """Probes and data pulls run as the node user with the same clean environment as a managed run."""
        path = f"{self.root}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        clean = ["env", "-i", f"HOME={self.home}", f"PATH={path}", "LANG=C.UTF-8", *argv]
        return ["sudo", "-u", self.run_user, "-H", "--", *clean] if self.run_user and getattr(os, "geteuid", lambda: -1)() == 0 else clean

    def tool(self, pin: Pin) -> dict[str, Any]:
        source_sha, image, digest = "", "", ""
        if pin.install in ("github-release", "script"):
            archive = self.root / "cache" / pin.name / pin.version / PurePosixPath(pin.url).name
            source_sha = download(pin.url, archive, pin.sha256, self.schemes)
            tree = self.root / "tools" / pin.name / pin.version
            marker = tree / ".rt-source"
            if not marker.is_file() or marker.read_text(encoding="utf-8").strip() != source_sha:
                if tree.exists():
                    shutil.rmtree(tree)
                unpack(archive, tree, pin.binary)
                if pin.name in SCRIPTS:
                    run([item.format(tree=tree) for item in SCRIPTS[pin.name][0]])
                marker.write_text(source_sha + "\n", encoding="utf-8")
            path = (tree / SCRIPTS[pin.name][1]).resolve() if pin.name in SCRIPTS else locate(tree, pin.binary)
        elif pin.install == "apt":
            # unattended-upgrades holds the dpkg lock on a fresh Ubuntu; wait for it instead of failing.
            run(["apt-get", "-o", "DPkg::Lock::Timeout=900", "install", "-y", "-q", "--no-install-recommends", pin.package],
                env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})
            found = shutil.which(pin.binary, path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            if not found:
                raise ValueError(f"apt package {pin.package} did not install {pin.binary}")
            path = Path(found).resolve()
        elif pin.install == "pip":
            if pin.lock is None:
                raise ValueError(f"no hash lock {pin.name}.lock.txt; pip tools install only from a lock")
            venv = self.root / "venvs" / pin.name
            # Hashed with LF endings, so the recorded value does not depend on how the checkout was copied.
            sources = [path for path in (pin.lock, pin.build_lock, *(file for _, file in pin.stand_ins)) if path is not None]
            source_sha = hashlib.sha256(b"\0".join(path.read_bytes().replace(b"\r\n", b"\n") for path in sources)).hexdigest()
            marker = venv / ".rt-source"
            if not marker.is_file() or marker.read_text(encoding="utf-8").strip() != source_sha:
                # A fresh venv per lock, so nothing installed outside the lock stays behind.
                if venv.exists():
                    shutil.rmtree(venv)
                run([sys.executable, "-m", "venv", str(venv)])
                pip = [str(venv / "bin" / "pip"), "install", "--disable-pip-version-check", "--no-input", "-q",
                       "--require-hashes"]
                if pin.build_lock is not None:
                    # pip does not hash-check what it fetches into an isolated build environment, so the sdists
                    # build without isolation against these hash-pinned build tools.
                    run([*pip, "--only-binary=:all:", "-r", str(pin.build_lock)])
                # The lock lists every distribution, so pip need not resolve, and --no-deps lets the lock override a
                # version a dependency pins when that version is vulnerable.
                run([*pip, "--no-deps", "--no-build-isolation", "-r", str(pin.lock)])
                site = venv / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"
                for module, file in pin.stand_ins:
                    shutil.copyfile(file, site / f"{module}.py")
                marker.write_text(source_sha + "\n", encoding="utf-8")
            path = venv / "bin" / pin.binary
            if not path.is_file():
                raise ValueError(f"pip package {pin.package} has no console script {pin.binary}")
        else:
            image, digest = pin.image, self.pull(pin)
        entry: dict[str, Any] = {"name": pin.name, "binary": pin.binary, "version": pin.version, "install": pin.install,
                                 "path": "", "link": "", "sha256": "", "link_sha256": "", "source_sha256": source_sha,
                                 "signature": pin.signature, "version_args": list(pin.version_args),
                                 "image": image, "digest": digest}
        if pin.binary:
            link = self.root / "bin" / pin.binary
            place(link, path, WRAPPERS.get(pin.binary))
            entry |= {"path": str(path), "link": str(link), "sha256": sha256_file(path), "link_sha256": sha256_file(link)}
            self.verify(pin, link)
        self.capture_help(pin)
        return entry

    def pull(self, pin: Pin) -> str:
        run(["docker", "pull", pin.image])
        listed = json.loads(run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", pin.image]).stdout or "[]")
        repository = pin.image.rsplit(":", 1)[0]
        digests = [item.split("@", 1)[1] for item in listed if item.startswith(repository + "@")]
        if pin.digest:
            if pin.digest not in digests:
                raise ValueError(f"{pin.image} pulled as {', '.join(digests) or 'no digest'}, not the pinned {pin.digest}")
            return pin.digest
        if len(digests) != 1:
            raise ValueError(f"{pin.image} has {len(digests)} repository digests; pin one")
        return digests[0]

    def verify(self, pin: Pin, link: Path) -> None:
        completed = run(self.as_user([str(link), *pin.version_args]), timeout=PROBE_TIMEOUT, check=False)
        if not re.search(pin.signature, completed.stdout + completed.stderr):
            raise ValueError(f"{pin.binary} version output does not match {pin.signature!r}: "
                             f"{(completed.stdout + completed.stderr).strip()[:300]!r}")

    def capture_help(self, pin: Pin) -> None:
        """Saved for checking adapter flags against the installed version later."""
        help_dir = self.root / "help"
        help_dir.mkdir(exist_ok=True)
        attempts: list[list[str]] = []
        if pin.binary:
            link = str(self.root / "bin" / pin.binary)
            attempts = [self.as_user([link, "--help"]), self.as_user([link, "-h"])]
        elif pin.name in IMAGE_HELP:
            attempts = [["docker", "run", "--rm", "--pull", "never", "--network", "none", pin.image, *IMAGE_HELP[pin.name]]]
        for argv in attempts:
            completed = run(argv, timeout=PROBE_TIMEOUT, check=False)
            text = (completed.stdout + completed.stderr).strip()
            if text:
                (help_dir / f"{pin.name}.txt").write_text(text[:MAX_HELP] + "\n", encoding="utf-8")
                return

    def data(self, item: Data) -> dict[str, Any]:
        archive = self.root / "cache" / "data" / item.name / item.version / PurePosixPath(item.url).name
        sha = download(item.url, archive, item.sha256, self.schemes)
        destination = Path(item.path)
        marker = destination / ".rt-source"
        if not marker.is_file() or marker.read_text(encoding="utf-8").strip() != sha:
            destination.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=destination.parent) as scratch:
                unpack(archive, Path(scratch) / "x", item.name)
                top = list((Path(scratch) / "x").iterdir())
                source = top[0] if len(top) == 1 and top[0].is_dir() else Path(scratch) / "x"
                if destination.exists():
                    shutil.rmtree(destination)
                source.rename(destination)
            marker.write_text(sha + "\n", encoding="utf-8")
        return {"name": item.name, "version": item.version, "path": item.path, "url": item.url, "sha256": sha}

    def docker_entry(self) -> dict[str, Any]:
        found = shutil.which("docker", path="/usr/bin:/bin")
        if not found:
            raise ValueError("docker is not installed")
        version = re.search(r"Docker version ([0-9][\w.~+-]*)", run([found, "--version"]).stdout)
        if not version:
            raise ValueError("docker --version gave no version")
        path, link = Path(found).resolve(), self.root / "bin" / "docker"
        place(link, path, None)
        return {"name": "docker", "binary": "docker", "version": version.group(1), "install": "apt", "path": str(path),
                "link": str(link), "sha256": sha256_file(path), "link_sha256": sha256_file(link), "source_sha256": "",
                "signature": f"Docker version {re.escape(version.group(1))}", "version_args": ["--version"],
                "image": "", "digest": ""}

    def install(self, pins: list[Pin], *, with_docker: bool = True) -> Result:
        result = Result()
        for directory in ("bin", "cache", "tools", "venvs", "help", "data"):
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        if with_docker:
            try:
                result.entries.append(self.docker_entry())
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
                result.failures.append(f"docker: {exc}")
        for number, pin in enumerate(pins, 1):
            print(f"Installing {pin.name} {pin.version} ({number} of {len(pins)})", file=sys.stderr, flush=True)
            try:
                result.entries.append(self.tool(pin))
                for item in pin.downloads:
                    result.data.append(self.data(item))
                for argv in pin.commands:
                    run(self.as_user([str(self.root / "bin" / argv[0]), *argv[1:]]), timeout=3600)
            except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired, tarfile.TarError, zipfile.BadZipFile) as exc:
                result.failures.append(f"{pin.name}: {exc}")
        return result


def write_manifest(root: Path, result: Result) -> Path:
    path = root / "node_manifest.toml"
    partial = path.with_suffix(".tmp")
    partial.write_text(dump_manifest(str(root), result.entries, result.data), encoding="utf-8")
    partial.chmod(0o644)
    partial.replace(path)
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("check", "install"))
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--root", default="/opt/redteam")
    parser.add_argument("--run-user", default="")
    args = parser.parse_args(argv)
    try:
        pins = load_pins(args.tools, args.root)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if args.command == "check":
        for pin in pins:
            lock = "" if pin.install != "pip" else f"\tlock={pin.lock.name if pin.lock else 'missing'}{'+build' if pin.build_lock else ''}"
            print(f"{pin.name}\t{pin.install}\t{pin.version}\t{pin.binary or pin.image}"
                  f"\tdownloads={len(pin.downloads)}\tcommands={len(pin.commands)}\tnotes={len(pin.notes)}{lock}")
        return 0
    root = Path(args.root)
    result = Installer(root, args.run_user).install(pins)
    print(write_manifest(root, result).read_text(encoding="utf-8"), end="")
    for failure in result.failures:
        print(f"FAILED {failure}", file=sys.stderr)
    return 1 if result.failures else 0


if __name__ == "__main__":
    sys.exit(main())
