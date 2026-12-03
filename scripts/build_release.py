from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DIST_DIR = PROJECT_ROOT / "dist"
RELEASE_DIR = PROJECT_ROOT / "release"


def project_metadata() -> tuple[str, str]:
    raw = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = raw["project"]
    return project["name"], project["version"]


def build_wheel() -> Path:
    name, version = project_metadata()
    wheel_name = f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
    wheel_path = DIST_DIR / wheel_name
    subprocess.run(
        [sys.executable, "-m", "pip", "wheel", ".", "--no-deps", "--wheel-dir", str(DIST_DIR)],
        cwd=PROJECT_ROOT,
        check=True,
    )
    if not wheel_path.exists():
        candidates = sorted(DIST_DIR.glob(f"{name.replace('-', '_')}-{version}-*.whl"))
        if not candidates:
            raise FileNotFoundError(f"Could not find built wheel for {name} {version}")
        wheel_path = candidates[-1]
    return wheel_path


def reset_dir(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)


def copy_bundle(source_dir: Path, bundle_dir: Path, wheel_path: Path) -> None:
    reset_dir(bundle_dir)
    for item in source_dir.iterdir():
        target = bundle_dir / item.name
        if item.is_dir():
            shutil.copytree(item, target)
        else:
            shutil.copy2(item, target)
    wheels_dir = bundle_dir / "wheels"
    wheels_dir.mkdir(exist_ok=True)
    shutil.copy2(wheel_path, wheels_dir / wheel_path.name)


def zip_dir(source_dir: Path, zip_path: Path) -> None:
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(source_dir.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(source_dir.parent))


def build_release() -> list[Path]:
    name, version = project_metadata()
    wheel_path = build_wheel()
    RELEASE_DIR.mkdir(exist_ok=True)

    artifacts: list[Path] = []
    bundles = [
        ("windows-installer", PROJECT_ROOT / "packaging" / "windows"),
        ("usb-installer", PROJECT_ROOT / "packaging" / "usb"),
    ]
    for suffix, source in bundles:
        bundle_dir = RELEASE_DIR / f"{name}-{version}-{suffix}"
        copy_bundle(source, bundle_dir, wheel_path)
        zip_path = RELEASE_DIR / f"{name}-{version}-{suffix}.zip"
        zip_dir(bundle_dir, zip_path)
        artifacts.append(zip_path)
    return artifacts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Windows and USB release installer bundles.")
    parser.parse_args(argv)
    artifacts = build_release()
    for artifact in artifacts:
        print(artifact)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
