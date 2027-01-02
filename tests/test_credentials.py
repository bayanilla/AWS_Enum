import hashlib
import json
import stat
import time

import pytest
from botocore.exceptions import NoCredentialsError

from aws_enum import credentials, scanner, server
from aws_enum.credentials import Credentials, parse, sso_profile
from aws_enum.store import Store

KEY, SECRET, TOKEN = "ASIAEXAMPLE", "abc/def+ghi", "IQoJb3JpZ2lu//token+part=="


@pytest.mark.parametrize(
    "text",
    [
        f'export AWS_ACCESS_KEY_ID="{KEY}"\nexport AWS_SECRET_ACCESS_KEY="{SECRET}"\nexport AWS_SESSION_TOKEN="{TOKEN}"',
        f"SET AWS_ACCESS_KEY_ID={KEY}\r\nSET AWS_SECRET_ACCESS_KEY={SECRET}\r\nSET AWS_SESSION_TOKEN={TOKEN}",
        f'$Env:AWS_ACCESS_KEY_ID="{KEY}"\n$Env:AWS_SECRET_ACCESS_KEY="{SECRET}"\n$Env:AWS_SESSION_TOKEN="{TOKEN}"',
        f"[1_Audit]\naws_access_key_id = {KEY}\naws_secret_access_key = {SECRET}\naws_session_token = {TOKEN}",
        json.dumps({"Version": 1, "AccessKeyId": KEY, "SecretAccessKey": SECRET, "SessionToken": TOKEN}),
        json.dumps({"Credentials": {"AccessKeyId": KEY, "SecretAccessKey": SECRET, "SessionToken": TOKEN}}),
    ],
)
def test_reads_every_format_aws_hands_out(text):
    assert parse(text) == {"key": KEY, "secret": SECRET, "token": TOKEN}


@pytest.mark.parametrize(
    "text",
    [
        "",
        "hello",
        "[]",
        f"aws_access_key_id={KEY}",
        f"aws_access_key_id={KEY}\naws_secret_access_key={SECRET}",
        f"aws_access_key_id=AKIAEXAMPLE\naws_secret_access_key={SECRET}\naws_session_token={TOKEN}",
    ],
)
def test_refuses_anything_but_temporary_credentials(text):
    with pytest.raises(scanner.ScanError) as error:
        parse(text)
    assert SECRET not in str(error.value)


def test_finds_single_sign_on_behind_a_profile():
    settings = {
        "portal": {"sso_session": "work"},
        "audit": {"role_arn": "x", "source_profile": "portal"},
        "keys": {"aws_access_key_id": "x"},
        "loop": {"source_profile": "loop"},
    }
    assert sso_profile("portal", settings) == "portal"
    assert sso_profile("audit", settings) == "portal"
    assert not sso_profile("keys", settings)
    assert not sso_profile("loop", settings)
    assert not sso_profile("", settings)


@pytest.fixture
def client(accounts, tmp_path):
    client = server.create_app(Store(tmp_path), key="k").test_client()
    client.get("/?key=k")
    return client


def test_pasted_credentials_are_used_but_never_shown_or_saved(client, tmp_path):
    text = f"aws_access_key_id={KEY}\naws_secret_access_key={SECRET}\naws_session_token={TOKEN}"
    response = client.post("/api/credentials", json={"pasted": text})
    assert response.status_code == 200
    assert response.json["pasted"] is True
    scan_id = client.post("/api/scans", json={"regions": ["us-east-1"]}).json["id"]
    deadline = time.time() + 60
    while client.get(f"/api/scans/{scan_id}/progress").json["status"] == "running":
        assert time.time() < deadline
        time.sleep(0.1)
    saved = client.get(f"/api/scans/{scan_id}/export.json")
    on_disk = b"".join(path.read_bytes() for path in tmp_path.iterdir()).decode(errors="replace")
    seen = (
        response.text
        + client.get("/api/identity").text
        + saved.text
        + client.get("/api/scans").text
        + on_disk
    )
    for private in (KEY, SECRET, TOKEN):
        assert private not in seen
    assert scan_id in on_disk
    assert saved.json["options"]["profile"] == "pasted credentials"
    assert client.post("/api/credentials/forget").json["pasted"] is False


def test_rejected_credentials_are_not_kept():
    def reject(session):
        raise scanner.ScanError("no")

    chosen = Credentials()
    with pytest.raises(scanner.ScanError):
        chosen.paste(
            f"aws_access_key_id={KEY}\naws_secret_access_key={SECRET}\naws_session_token={TOKEN}", reject
        )
    assert chosen.label == ""


def test_unknown_profile_is_refused(client):
    response = client.post("/api/credentials", json={"profile": "missing"})
    assert response.status_code == 400
    assert client.get("/api/credentials").json["profile"] == ""


def test_having_no_credentials_yet_is_not_an_error(client, monkeypatch):
    def none(*args, **kwargs):
        raise NoCredentialsError()

    monkeypatch.setattr("botocore.signers.RequestSigner.sign", none)
    response = client.get("/api/identity")
    assert (response.status_code, response.json) == (200, {"account": ""})


def test_login_runs_the_aws_cli_for_the_sso_profile(tmp_path, monkeypatch):
    fake = tmp_path / "aws"
    fake.write_text('#!/bin/sh\necho "called with $*"\n')
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(credentials.shutil, "which", lambda name: str(fake))
    monkeypatch.setattr(credentials, "_profile_settings", lambda: {"default": {"sso_session": "work"}})
    chosen = Credentials()
    chosen.login()
    deadline = time.time() + 10
    while chosen.login_status()["status"] == "running":
        assert time.time() < deadline
        time.sleep(0.02)
    assert chosen.login_status() == {"status": "done", "output": "called with sso login --profile=default\n"}


def test_login_needs_a_single_sign_on_profile_and_the_cli(monkeypatch):
    monkeypatch.setattr(credentials, "_profile_settings", lambda: {})
    with pytest.raises(scanner.ScanError, match="does not use single sign-on"):
        Credentials().login()
    monkeypatch.setattr(credentials, "_profile_settings", lambda: {"default": {"sso_session": "work"}})
    monkeypatch.setattr(credentials.shutil, "which", lambda name: None)
    with pytest.raises(scanner.ScanError, match="not installed"):
        Credentials().login()


def test_a_profile_made_by_aws_login_works_and_can_use_a_role(accounts, tmp_path, monkeypatch):
    """botocore reads these only when its optional CRT package is installed. Help has both set-ups."""
    name = "arn:aws:iam::111111111111:user/analyst"
    config = tmp_path / "config"
    config.write_text(f"[profile console]\nlogin_session = {name}\nregion = us-east-1\n")
    for variable in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_LOGIN_CACHE_DIRECTORY", str(tmp_path))
    token = {
        "accessKeyId": KEY,
        "secretAccessKey": SECRET,
        "sessionToken": TOKEN,
        "accountId": "111111111111",
        "expiresAt": "2999-01-01T00:00:00Z",
    }
    saved = {"accessToken": token, "clientId": "x", "refreshToken": "x", "dpopKey": "x"}
    (tmp_path / f"{hashlib.sha256(name.encode()).hexdigest()}.json").write_text(json.dumps(saved))

    found = scanner.open_session("console").get_credentials().get_frozen_credentials()

    assert (found.access_key, found.token) == (KEY, TOKEN)

    with config.open("a") as more:
        more.write(
            "[profile reader]\nrole_arn = arn:aws:iam::111111111111:role/Reader\nsource_profile = console\n"
        )
    role = scanner.open_session("reader").get_credentials()
    assert role.method == "assume-role"
    assert role.get_frozen_credentials().access_key not in ("", KEY)
