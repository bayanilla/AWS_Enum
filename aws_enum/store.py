"""Saved scans. They describe real accounts, so files are readable only by the person who ran them."""

from __future__ import annotations

import csv
import io
import json
import os
import re
from pathlib import Path

_ID = re.compile(r"\d{8}-\d{6}-[0-9a-f]{6}")


class Store:
    def __init__(self, folder: Path | None = None):
        self.folder = folder or Path.home() / ".aws-enum" / "scans"

    def save(self, result: dict) -> Path:
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self.folder / f"{result['id']}.json"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(result, file)
        return path

    def load(self, scan_id: str) -> dict | None:
        path = self.folder / f"{scan_id}.json"
        if not _ID.fullmatch(scan_id) or not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def ids(self) -> list[str]:
        return sorted((p.stem for p in self.folder.glob("*.json") if _ID.fullmatch(p.stem)), reverse=True)


def _cell(value) -> str:
    text = json.dumps(value) if isinstance(value, dict | list) else str(value)
    # Names and tags can be set by others. Stop a spreadsheet from running one as a formula.
    return f"'{text}" if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(rows: list[dict]) -> str:
    out = io.StringIO()
    if rows:
        writer = csv.DictWriter(out, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows({k: "unknown" if v is None else _cell(v) for k, v in row.items()} for row in rows)
    return out.getvalue()
