"""Verify release integrity: the wheel in each bundle carries the current Python sources, the built UI and the node manifest."""

from __future__ import annotations

import hashlib
import io
import sys
import zipfile
from pathlib import Path

from build_release import PROJECT_ROOT, RELEASE_DIR, project_metadata

PACKAGE = "redteam_ai_toolkit"
# The console reads the node manifest from the installed package (execution_nodes.MANIFEST).
MANIFEST_IN_WHEEL = f"{PACKAGE}/node/node_manifest.toml"


def expected_files(root: Path = PROJECT_ROOT) -> dict[str, bytes]:
    """Every file the wheel must hold byte for byte: Python sources, static/dist and the node manifest."""
    source_root = root / "src"
    package = source_root / PACKAGE
    expected = {path.relative_to(source_root).as_posix(): path.read_bytes() for path in package.rglob("*.py")}
    dist = package / "static" / "dist"
    if not (dist / "index.html").is_file():
        raise ValueError(f"The console UI is not built: {dist / 'index.html'} is missing.")
    expected.update({path.relative_to(source_root).as_posix(): path.read_bytes()
                     for path in dist.rglob("*") if path.is_file()})
    expected[MANIFEST_IN_WHEEL] = (root / "packaging" / "node" / "node_manifest.toml").read_bytes()
    return expected


def check_wheel(wheel: zipfile.ZipFile, expected: dict[str, bytes], label: str) -> None:
    if wheel.testzip() is not None:
        raise ValueError(f"Corrupt wheel in {label}")
    names = set(wheel.namelist())
    for relative_name, source in expected.items():
        if relative_name not in names:
            raise ValueError(f"{relative_name} is missing from the wheel in {label}")
        if wheel.read(relative_name) != source:
            raise ValueError(f"Bundled file {relative_name} differs from current tree: {label}")


def verify_wheel(path: Path) -> None:
    """Check one built wheel on its own, before it is bundled."""
    with zipfile.ZipFile(path) as wheel:
        check_wheel(wheel, expected_files(), str(path))
    print(f"{path.name}: verified Python sources, static/dist and the node manifest")


def verify_release() -> None:
    name, version = project_metadata()
    expected = expected_files()
    for suffix in ("windows-installer", "usb-installer"):
        bundle = RELEASE_DIR / f"{name}-{version}-{suffix}.zip"
        with zipfile.ZipFile(bundle) as archive:
            if archive.testzip() is not None:
                raise ValueError(f"Corrupt release archive: {bundle}")
            wheels = [item for item in archive.namelist() if item.endswith(".whl")]
            if len(wheels) != 1:
                raise ValueError(f"Expected one toolkit wheel in {bundle}")
            with zipfile.ZipFile(io.BytesIO(archive.read(wheels[0]))) as wheel:
                check_wheel(wheel, expected, str(bundle))
        digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
        print(f"{bundle.name}: verified Python sources, static/dist and the node manifest; SHA256 {digest}")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        verify_wheel(Path(sys.argv[1]))
    else:
        verify_release()
