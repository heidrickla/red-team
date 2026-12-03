from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_windows_installer_bundle_templates_exist() -> None:
    windows = ROOT / "packaging" / "windows"

    assert (windows / "install.ps1").is_file()
    assert (windows / "uninstall.ps1").is_file()
    assert (windows / "README.md").is_file()
    install_text = (windows / "install.ps1").read_text(encoding="utf-8")
    assert "python -m venv" in install_text
    assert "--no-index --find-links" in install_text
    assert "redteam-ai-toolkit" in install_text
    assert "launch-console.ps1" in install_text


def test_usb_installer_bundle_templates_exist() -> None:
    usb = ROOT / "packaging" / "usb"

    assert (usb / "install-from-usb.ps1").is_file()
    assert (usb / "launch-console.ps1").is_file()
    assert (usb / "README.md").is_file()
    install_text = (usb / "install-from-usb.ps1").read_text(encoding="utf-8")
    assert "This USB bundle installs the toolkit offline" in install_text
    assert "--no-index --find-links" in install_text


def test_release_builder_creates_named_installer_archives() -> None:
    builder = (ROOT / "scripts" / "build_release.py").read_text(encoding="utf-8")

    assert "windows-installer" in builder
    assert "usb-installer" in builder
    assert "zipfile.ZipFile" in builder
    assert "pip\", \"wheel\"" in builder
