"""The analyst's own name and logo in the top bar. It works like the Branding page of Cyber Terrain Scout.

A logo is recognized by its content, never by its file name. SVG is refused because it can carry script.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import struct
import tempfile
import unicodedata
from dataclasses import dataclass, replace
from pathlib import Path

from .scanner import ScanError

BASE_NAME = "AWS Enum"
MAX_PREFIX = 40
MAX_LOGO_BYTES = 512 * 1024
MAX_LOGO_SIDE = 2048
LOGO_SIZES = ("small", "medium")
# A logo arrives as base64 inside JSON, which makes it a third larger.
MAX_REQUEST_BYTES = MAX_LOGO_BYTES * 4 // 3 + 16 * 1024


class BrandingError(ScanError):
    """The name or logo cannot be used. The message is shown to the person who chose it."""


@dataclass(frozen=True)
class Branding:
    prefix: str = ""
    logo: bytes = b""
    logo_type: str = ""
    logo_size: str = "medium"

    def describe(self) -> dict:
        # The version makes the browser fetch a new logo instead of showing the one it already has.
        version = hashlib.sha256(self.logo).hexdigest()[:12]
        return {
            "prefix": self.prefix,
            "logo": f"/api/branding/logo?v={version}" if self.logo else "",
            "logo_size": self.logo_size,
        }


class BrandingFile:
    """Saved once for each user of this computer, so every later start has it too."""

    def __init__(self, path: Path | None = None):
        self.path = path or Path.home() / ".aws-enum" / "branding.json"

    def load(self) -> Branding:
        """The saved branding, or the default when there is none or the file is damaged."""
        try:
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            logo = base64.b64decode(saved["logo"])
            return Branding(
                clean_prefix(saved["prefix"]),
                logo,
                logo_type(logo) if logo else "",
                _known_size(saved["logo_size"]),
            )
        except (OSError, ValueError, TypeError, KeyError, ScanError):
            return Branding()

    def update(self, body) -> Branding:
        """Check and save a change. Without a new logo, the current one stays unless they remove it."""
        if not isinstance(body, dict):
            raise BrandingError("Enter a name or choose a logo.")
        new = replace(self.load(), prefix=clean_prefix(str(body.get("prefix") or "")))
        if "logo_size" in body:
            new = replace(new, logo_size=_known_size(body["logo_size"]))
        if body.get("logo"):
            try:
                logo = base64.b64decode(str(body["logo"]), validate=True)
            except (binascii.Error, ValueError):
                raise BrandingError("The logo did not arrive whole. Choose the file again.") from None
            new = replace(new, logo=logo, logo_type=logo_type(logo))
        elif body.get("remove_logo"):
            new = replace(new, logo=b"", logo_type="")
        try:
            self._save(new)
        except OSError as error:
            raise BrandingError(f"Could not save to {self.path}: {error.strerror}.") from error
        return new

    def reset(self) -> Branding:
        try:
            self.path.unlink(missing_ok=True)
        except OSError as error:
            raise BrandingError(f"Could not remove {self.path}: {error.strerror}.") from error
        return Branding()

    def _save(self, branding: Branding) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        content = {
            "prefix": branding.prefix,
            "logo": base64.b64encode(branding.logo).decode("ascii"),
            "logo_size": branding.logo_size,
        }
        # Written beside the file and then swapped in, so a failed write keeps the old branding.
        descriptor, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".branding-")
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as file:
                json.dump(content, file)
            os.replace(temporary, self.path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise


def _known_size(size) -> str:
    if size not in LOGO_SIZES:
        raise BrandingError("Choose Small or Medium for the logo size.")
    return size


def clean_prefix(raw: str) -> str:
    text = unicodedata.normalize("NFC", raw)
    text = re.sub(r"\s+", " ", text).strip()
    if any(unicodedata.category(character) in ("Cc", "Cf", "Co", "Cs") for character in text):
        raise BrandingError("The name cannot contain control or invisible characters.")
    if text.casefold().endswith(BASE_NAME.casefold()):  # they typed the whole name
        text = text[: -len(BASE_NAME)].rstrip(" -·")
    if len(text) > MAX_PREFIX:
        raise BrandingError(f"Keep the name to {MAX_PREFIX} characters or fewer.")
    return text


def logo_type(data: bytes) -> str:
    """The MIME type of a logo, from its content."""
    if len(data) > MAX_LOGO_BYTES:
        raise BrandingError(f"The logo must be {MAX_LOGO_BYTES // 1024} KB or smaller.")
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        kind, measure = "image/png", _png_size
    elif data.startswith(b"\xff\xd8\xff"):
        kind, measure = "image/jpeg", _jpeg_size
    elif data[:6] in (b"GIF87a", b"GIF89a"):
        kind, measure = "image/gif", _gif_size
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        kind, measure = "image/webp", _webp_size
    else:
        raise BrandingError("Use a PNG, JPEG, GIF or WebP image for the logo. SVG is not accepted.")
    try:
        width, height = measure(data)
    except (struct.error, IndexError):
        width = height = 0
    if not (0 < width <= MAX_LOGO_SIDE and 0 < height <= MAX_LOGO_SIDE):
        raise BrandingError(
            f"The logo must be a valid image, at most {MAX_LOGO_SIDE} by {MAX_LOGO_SIDE} pixels."
        )
    return kind


def _png_size(data: bytes) -> tuple[int, int]:
    return struct.unpack(">II", data[16:24]) if data[12:16] == b"IHDR" else (0, 0)


def _gif_size(data: bytes) -> tuple[int, int]:
    return struct.unpack("<HH", data[6:10])


def _webp_size(data: bytes) -> tuple[int, int]:
    chunk = data[12:16]
    if chunk == b"VP8 ":
        width, height = struct.unpack("<HH", data[26:30])
        return width & 0x3FFF, height & 0x3FFF
    if chunk == b"VP8L":
        (bits,) = struct.unpack("<I", data[21:25])
        return (bits & 0x3FFF) + 1, (bits >> 14 & 0x3FFF) + 1
    if chunk == b"VP8X" and len(data) >= 30:
        return int.from_bytes(data[24:27], "little") + 1, int.from_bytes(data[27:30], "little") + 1
    return 0, 0


def _jpeg_size(data: bytes) -> tuple[int, int]:
    at = 2
    while data[at] == 0xFF:
        marker = data[at + 1]
        if marker == 0xFF:  # padding
            at += 1
        elif 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            height, width = struct.unpack(">HH", data[at + 5 : at + 9])
            return width, height
        else:
            at += 2 + struct.unpack(">H", data[at + 2 : at + 4])[0]
    return 0, 0
