from pathlib import Path

from netwatcher import api


def test_logo_asset_present():
    logo_path = Path(api.__file__).parent / "dashboard" / "netwatcher.png"
    assert logo_path.exists()


def test_static_mount_registered():
    assert any(getattr(route, "path", None) == "/static" for route in api.app.routes)


def test_dashboard_references_logo():
    html_path = Path(api.__file__).parent / "dashboard" / "index.html"
    html = html_path.read_text(encoding="utf-8")
    assert "/static/netwatcher.png" in html
