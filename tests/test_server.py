import re
import socket
import stat
import time

import pytest

from aws_enum import server
from aws_enum.__main__ import main
from aws_enum.branding import BrandingFile
from aws_enum.store import Store, to_csv


@pytest.fixture
def app(accounts, tmp_path):
    branding = BrandingFile(tmp_path / "branding.json")
    return server.create_app(Store(tmp_path / "scans"), key="test-key", branding=branding)


@pytest.fixture
def client(app):
    client = app.test_client()
    assert client.get("/?key=test-key").status_code == 302
    return client


def test_key_is_required(app):
    stranger = app.test_client()
    assert stranger.get("/").status_code == 403
    assert stranger.get("/?key=wrong").status_code == 403
    assert stranger.get("/api/scans").status_code == 403
    assert stranger.post("/api/scans", json={}).status_code == 403


def test_other_host_names_are_refused(client):
    assert client.get("/api/scans", headers={"Host": "evil.example:8750"}).status_code == 403


def test_page_and_setup(client):
    page = client.get("/")
    assert page.status_code == 200
    assert "default-src 'self'" in page.headers["Content-Security-Policy"]
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/overview.js").status_code == 200
    assert "us-east-1" in client.get("/api/setup").json["regions"]
    assert client.get("/api/setup").json["version"]


def test_every_theme_in_the_menu_has_colors(client):
    offered = re.findall(r'\["([a-z-]+)", "', client.get("/static/theme.js").text)
    css = client.get("/static/themes.css").text
    assert offered[0] == "graphite"  # the default, as in Cyber Terrain Scout
    assert len(offered) == 7
    assert all(f'[data-theme="{name}"] {{\n' in css for name in offered)
    assert client.get("/static/signal_traces.svg").status_code == 200


def test_scan_from_start_to_export(client, tmp_path):
    started = client.post("/api/scans", json={"regions": ["us-east-1"]})
    assert started.status_code == 202
    scan_id = started.json["id"]
    assert client.post("/api/scans", json={}).status_code == 400  # one at a time
    deadline = time.time() + 60
    while client.get(f"/api/scans/{scan_id}/progress").json["status"] == "running":
        assert time.time() < deadline
        time.sleep(0.1)
    assert client.get(f"/api/scans/{scan_id}").json["status"] == "done"
    assert "example-org-trail" in client.get(f"/api/scans/{scan_id}/assets.csv").text
    path = tmp_path / "scans" / f"{scan_id}.json"
    while not path.exists():
        assert time.time() < deadline
        time.sleep(0.05)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_bad_requests_get_a_message(client):
    for body in ({"organization": True}, {"regions": "us-east-1"}, {"regions": ["nope"]}):
        response = client.post("/api/scans", json=body)
        assert response.status_code == 400, body
        assert response.json["error"]


def test_unknown_scans_are_not_found(client):
    assert client.get("/api/scans/20270101-000000-abcdef").status_code == 404
    assert client.get("/api/scans/..%2F..%2Fetc").status_code == 404
    assert client.get("/api/scans/20270101-000000-abcdef/secrets.csv").status_code == 404


def test_csv_cannot_carry_formulas():
    assert "'=HYPERLINK" in to_csv([{"name": "=HYPERLINK(1)", "tags": {"a": 1}}])


def test_a_second_copy_says_that_the_port_is_in_use(capsys):
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen()
        assert main(["ui", "--no-browser", "--port", str(other.getsockname()[1])]) == 1
    assert "already running" in capsys.readouterr().err
