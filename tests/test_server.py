import re
import socket
import stat
import time

import pytest

from aws_enum import docs, server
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
    files = list((tmp_path / "scans").iterdir())
    assert files and all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in files)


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


@pytest.fixture
def taken():
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen()
        yield other.getsockname()[1]


@pytest.fixture
def served(monkeypatch, tmp_path):
    """The ports that the command line would have served on."""
    ports = []
    # Starting the page unpacks the assistant's documentation. Keep that out of the home folder.
    unpacked = tmp_path / "aws-docs.sqlite"
    monkeypatch.setenv("AWS_ENUM_DOCS", str(unpacked))

    class Server:
        def serve_forever(self):
            raise KeyboardInterrupt

    def make_server(host, port, app, **options):
        ports.append(port)
        return Server()

    monkeypatch.setattr("werkzeug.serving.make_server", make_server)
    yield ports
    unpacked.unlink(missing_ok=True)  # about 100 MB


def test_the_next_free_port_is_used_when_the_default_is_taken(taken, served, monkeypatch, capsys):
    monkeypatch.setattr("aws_enum.__main__.DEFAULT_PORT", taken)
    assert main(["ui", "--no-browser"]) == 0
    output = capsys.readouterr()
    assert taken < served[0] < taken + 20
    assert f"http://127.0.0.1:{served[0]}/" in output.out
    assert "may still be running" in output.err


def test_starting_the_page_unpacks_the_documentation_that_comes_with_it(served, monkeypatch, capsys):
    monkeypatch.setattr("aws_enum.__main__._in_use", lambda port: False)
    assert main(["ui", "--no-browser"]) == 0
    assert "Unpacked the copy of the AWS documentation" in capsys.readouterr().out
    info = docs.Index().info()
    assert info["pack"] == "core" and int(info["pages"]) > 5000 and "CC BY-SA 4.0" in info["license"]
    assert main(["ui", "--no-browser"]) == 0
    assert "Unpacked" not in capsys.readouterr().out  # only the first time, and after an update


def test_no_free_port_is_an_error(served, monkeypatch, capsys):
    monkeypatch.setattr("aws_enum.__main__._in_use", lambda port: True)
    assert main(["ui", "--no-browser"]) == 1
    assert not served
    assert "all in use" in capsys.readouterr().err


def test_a_chosen_port_is_never_swapped_for_another(taken, served, capsys):
    assert main(["ui", "--no-browser", "--port", str(taken)]) == 1
    assert not served
    assert f"Port {taken} is in use" in capsys.readouterr().err


def test_two_copies_stay_open_in_one_browser(tmp_path):
    copies = {
        f"http://127.0.0.1:{port}": server.create_app(Store(tmp_path), key=f"key-{port}")
        for port in (8750, 8751)
    }
    cookies = {}
    for address, app in copies.items():
        response = app.test_client().get(f"/?key={app.config['KEY']}", base_url=address)
        name, value = response.headers["Set-Cookie"].split(";")[0].split("=")
        cookies[name] = value
    header = "; ".join(f"{name}={value}" for name, value in cookies.items())
    for address, app in copies.items():
        client = app.test_client(use_cookies=False)
        assert client.get("/", base_url=address, headers={"Cookie": header}).status_code == 200
