import base64
import struct

import pytest

from aws_enum import server
from aws_enum.branding import MAX_LOGO_BYTES, Branding, BrandingError, BrandingFile, clean_prefix, logo_type
from aws_enum.store import Store


def png(width=32, height=16):
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sII", 13, b"IHDR", width, height) + bytes(5)


def encoded(data):
    return base64.b64encode(data).decode()


@pytest.fixture
def saved(tmp_path):
    return BrandingFile(tmp_path / "home" / "branding.json")


@pytest.fixture
def client(saved, tmp_path):
    client = server.create_app(Store(tmp_path / "scans"), key="test-key", branding=saved).test_client()
    client.get("/?key=test-key")
    return client


def test_name_is_cleaned():
    assert clean_prefix("  Ford   Motor ") == "Ford Motor"
    assert clean_prefix("Ford AWS Enum") == "Ford"
    for bad in ("x" * 41, "Ford\u202e", "Ford\x00"):
        with pytest.raises(BrandingError):
            clean_prefix(bad)


def test_every_logo_format_is_measured():
    jpeg = b"\xff\xd8\xff\xe0\x00\x04ab\xff\xc0\x00\x0b\x08" + struct.pack(">HH", 16, 32) + bytes(8)
    webp = b"RIFF\x00\x00\x00\x00WEBP"
    lossless = webp + b"VP8L" + bytes(4) + b"\x2f" + struct.pack("<I", 31 | 15 << 14)
    lossy = webp + b"VP8 " + bytes(10) + struct.pack("<HH", 32, 16)
    extended = webp + b"VP8X" + bytes(8) + b"\x1f\x00\x00\x0f\x00\x00"
    assert logo_type(png()) == "image/png"
    assert logo_type(jpeg) == "image/jpeg"
    assert logo_type(b"GIF89a" + struct.pack("<HH", 32, 16)) == "image/gif"
    assert [logo_type(data) for data in (lossless, lossy, extended)] == ["image/webp"] * 3


@pytest.mark.parametrize(
    "bad",
    [
        b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>',
        b"<html></html>",
        b"\x89PNG\r\n\x1a\n" + bytes(20),
        b"\xff\xd8\xff",
        png(4000, 10),
        png() + bytes(MAX_LOGO_BYTES),
    ],
)
def test_other_files_are_refused_and_nothing_changes(client, saved, bad):
    response = client.post("/api/branding", json={"prefix": "Ford", "logo": encoded(bad)})
    assert response.status_code == 400
    assert response.json["error"]
    assert saved.load() == Branding()


def test_save_keep_remove_and_reset(client, saved):
    assert client.get("/api/branding").json == {"prefix": "", "logo": "", "logo_size": "medium"}
    assert client.get("/api/branding/logo").status_code == 404

    body = {"prefix": "Ford", "logo": encoded(png()), "logo_size": "small"}
    first = client.post("/api/branding", json=body).json
    assert (first["prefix"], first["logo_size"]) == ("Ford", "small")
    logo = client.get(first["logo"])
    assert (logo.data, logo.mimetype) == (png(), "image/png")

    kept = client.post("/api/branding", json={"prefix": "Acme"}).json
    assert kept == {**first, "prefix": "Acme"}
    assert client.get("/api/branding").json == kept

    assert client.post("/api/branding", json={"prefix": "Acme", "remove_logo": True}).json["logo"] == ""
    assert client.post("/api/branding/reset", json={}).json["prefix"] == ""
    assert not saved.path.exists()


def test_largest_logo_fits_and_other_requests_stay_small(client):
    largest = png().ljust(MAX_LOGO_BYTES, b"\0")
    assert client.post("/api/branding", json={"logo": encoded(largest)}).status_code == 200
    assert client.post("/api/credentials", json={"pasted": encoded(largest)}).status_code == 413


def test_forms_from_other_pages_are_refused(client, saved):
    client.post("/api/branding", json={"prefix": "Ford"})
    for path in ("/api/branding", "/api/branding/reset"):
        assert client.post(path, data={"prefix": "Evil"}).status_code == 415
    assert saved.load().prefix == "Ford"


@pytest.mark.parametrize(
    "content", ["", "[]", '{"prefix": "Ford", "logo": "PHN2Zy8+", "logo_size": "small"}']
)
def test_damaged_file_gives_the_default(saved, content):
    saved.path.parent.mkdir()
    saved.path.write_text(content)
    assert saved.load() == Branding()
