from pathlib import Path


APP_DIR = Path(__file__).resolve().parents[1] / "macos" / "Netwatcher.app"


def test_app_bundle_exists():
    assert APP_DIR.exists()


def test_app_bundle_contents():
    info = APP_DIR / "Contents" / "Info.plist"
    launcher = APP_DIR / "Contents" / "MacOS" / "Netwatcher"
    icon = APP_DIR / "Contents" / "Resources" / "netwatcher.icns"
    assert info.exists()
    assert launcher.exists()
    assert icon.exists()


def test_launcher_opens_browser():
    launcher = APP_DIR / "Contents" / "MacOS" / "Netwatcher"
    text = launcher.read_text(encoding="utf-8")
    assert "Safari" in text
    assert "http://$HOST:$PORT" in text or "http://127.0.0.1:8080" in text


def test_launcher_prompts_for_admin():
    launcher = APP_DIR / "Contents" / "MacOS" / "Netwatcher"
    text = launcher.read_text(encoding="utf-8")
    assert "administrator privileges" in text


def test_launcher_is_relocatable():
    launcher = APP_DIR / "Contents" / "MacOS" / "Netwatcher"
    text = launcher.read_text(encoding="utf-8")
    assert "/Users/" not in text
    assert "Contents/Resources" in text
