"""Saved scans, in one SQLite database on this computer.

They describe real accounts, so the files are readable only by the person who ran the scan. Each account is
written as soon as it finishes, in one transaction, so a scan that is interrupted keeps every finished account
and can carry on from there. No credential is ever written here.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import threading
from collections.abc import Iterator
from dataclasses import asdict
from pathlib import Path

from .model import SEVERITIES, UNREAD, Account, Asset, Gap, Scan, category, integrity

_ID = re.compile(r"\d{8}-\d{6}-[0-9a-f]{6}")
KINDS = ("assets", "findings", "checks", "gaps")
DATABASE = "aws-enum.db"
# A scan in one of these states has stopped, and can carry on if some account is not finished.
STOPPED = ("interrupted", "paused", "cancelled", "failed", "done")
# Part of what AWS says when an organization policy denies a call, and the gap that stands for closed regions.
_POLICY_BLOCK = "service control policy"
CLOSED_REGIONS = "Regions that are closed to this account"
_LAST = 10**9  # the position of rows that belong to the scan and not to one account

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY, status TEXT, message TEXT, started REAL, finished REAL, caller TEXT, organization TEXT,
  notices TEXT, options TEXT, pid INTEGER, assets INTEGER DEFAULT 0, findings INTEGER DEFAULT 0,
  gaps INTEGER DEFAULT 0, version INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS accounts (
  scan_id TEXT, position INTEGER, id TEXT, name TEXT, status TEXT, result TEXT, message TEXT, regions TEXT,
  blocked TEXT, started REAL, finished REAL, PRIMARY KEY (scan_id, id));
CREATE TABLE IF NOT EXISTS assets (
  scan_id TEXT, owner TEXT, position INTEGER, key TEXT, account TEXT, region TEXT, service TEXT, type TEXT,
  id TEXT, arn TEXT, name TEXT, state TEXT, created TEXT, public INTEGER, gone INTEGER, category TEXT,
  tags TEXT, details TEXT, haystack TEXT, UNIQUE (scan_id, key));
CREATE INDEX IF NOT EXISTS assets_order ON assets (scan_id, position, type, name, key);
CREATE INDEX IF NOT EXISTS assets_owner ON assets (scan_id, owner);
CREATE INDEX IF NOT EXISTS assets_counts ON assets (scan_id, gone, account, region, type, category, public);
CREATE TABLE IF NOT EXISTS findings (
  scan_id TEXT, owner TEXT, position INTEGER, rank INTEGER, severity TEXT, category TEXT, title TEXT,
  detail TEXT, next_step TEXT, account TEXT, region TEXT, asset TEXT, asset_name TEXT, haystack TEXT);
CREATE INDEX IF NOT EXISTS findings_order ON findings (scan_id, rank, title, position);
CREATE INDEX IF NOT EXISTS findings_owner ON findings (scan_id, owner);
CREATE INDEX IF NOT EXISTS findings_asset ON findings (scan_id, asset);
CREATE TABLE IF NOT EXISTS checks (
  scan_id TEXT, owner TEXT, position INTEGER, account TEXT, region TEXT, source TEXT, status TEXT, note TEXT,
  failing INTEGER);
CREATE INDEX IF NOT EXISTS checks_place ON checks (scan_id, account, region, source, status);
CREATE INDEX IF NOT EXISTS checks_owner ON checks (scan_id, owner);
CREATE TABLE IF NOT EXISTS gaps (
  scan_id TEXT, owner TEXT, position INTEGER, account TEXT, region TEXT, what TEXT, reason TEXT, message TEXT,
  count INTEGER, haystack TEXT);
CREATE INDEX IF NOT EXISTS gaps_order ON gaps (scan_id, position);
CREATE INDEX IF NOT EXISTS gaps_owner ON gaps (scan_id, owner);
"""
_COLUMNS = {
    "assets": "key, account, region, service, type, id, arn, name, state, created, public, tags, details",
    "findings": "severity, category, title, detail, next_step, account, region, asset, asset_name",
    "checks": "account, region, source, status, note, failing",
    "gaps": "account, region, what, reason, message, count",
}
_ORDER = {
    "assets": "position, type, name, key",
    "findings": "rank, title, position, rowid",
    "checks": "position, account, region, source",
    "gaps": "position, rowid",
}


def unread(gap: Gap | dict) -> bool:
    """Whether a gap leaves something unread that the account's own access could have shown.

    A region or service that an organization policy closes is closed to everyone in the account, so it is
    reported as a gap but does not make the account's result partial.
    """
    gap = asdict(gap) if isinstance(gap, Gap) else gap
    if gap["reason"] not in UNREAD:
        return False
    return gap["what"] != CLOSED_REGIONS and _POLICY_BLOCK not in gap["message"].lower()


def _alive(pid: int | None) -> bool:
    if not pid:
        return False
    if pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True  # it exists but belongs to someone else
    return True


class Store:
    def __init__(self, folder: Path | None = None, memory: bool = False):
        """Scans are kept in `folder`. `memory` keeps them only while this process runs, for a one-off scan."""
        self.folder = folder or Path.home() / ".aws-enum" / "scans"
        self._lock = threading.RLock()
        self._running: set[str] = set()  # scans that this process is running now
        if memory:
            self._db = sqlite3.connect(":memory:", check_same_thread=False)
        else:
            self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = self.folder / DATABASE
            # Created first with the right permissions. SQLite gives its side files the same ones.
            os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
            self._db = sqlite3.connect(path, check_same_thread=False, timeout=30)
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.row_factory = sqlite3.Row
        with self._lock, self._db:
            self._db.executescript(_SCHEMA)
        self._memory = memory
        if not memory:
            self._mark_interrupted()

    # --- Writing ---------------------------------------------------------------------------------

    def _mark_interrupted(self) -> None:
        """A scan that was running when its process ended. Its finished accounts are all here."""
        with self._lock, self._db:
            for row in self._db.execute("SELECT id, pid FROM scans WHERE status = 'running'").fetchall():
                if row["id"] in self._running or _alive(row["pid"]):
                    continue
                self._db.execute(
                    "UPDATE scans SET status = 'interrupted', message = ?, version = version + 1 WHERE id = ?",
                    ("AWS Enum stopped before this scan finished. Finished accounts were kept.", row["id"]),
                )
                self._db.execute(
                    "UPDATE accounts SET status = 'pending', result = '', message = '' "
                    "WHERE scan_id = ? AND status = 'scanning'",
                    (row["id"],),
                )

    def update(self, scan: Scan) -> None:
        """Write the scan's own state and that of its accounts. Results are written by save_account."""
        described = scan.describe()
        with self._lock, self._db:
            if scan.status == "running":
                self._running.add(scan.id)
            else:
                self._running.discard(scan.id)
            self._db.execute(
                "INSERT INTO scans (id, status, message, started, finished, caller, organization, notices, "
                "options, pid) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET "
                "status = excluded.status, message = excluded.message, finished = excluded.finished, "
                "caller = excluded.caller, organization = excluded.organization, notices = excluded.notices, "
                "options = excluded.options, pid = excluded.pid, version = version + 1",
                (
                    scan.id,
                    described["status"],
                    described["message"],
                    described["started"],
                    described["finished"],
                    described["caller"],
                    described["organization"],
                    json.dumps(described["notices"]),
                    json.dumps(described["options"]),
                    os.getpid(),
                ),
            )
            self._write_accounts(scan.id, described["accounts"])

    def _write_accounts(self, scan_id: str, accounts: list[dict]) -> None:
        self._db.executemany(
            "INSERT OR REPLACE INTO accounts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    scan_id,
                    position,
                    a["id"],
                    a.get("name", ""),
                    a.get("status", "pending"),
                    a.get("result", ""),
                    a.get("message", ""),
                    json.dumps(a.get("regions") or []),
                    json.dumps(a.get("blocked") or []),
                    a.get("started"),
                    a.get("finished"),
                )
                for position, a in enumerate(accounts)
            ],
        )

    def save_account(self, scan: Scan, account: Account, part: Scan) -> None:
        """Replace everything this scan holds for one account with `part`, all at once or not at all."""
        position = scan.accounts.index(account)
        with part.lock:
            rows = {
                "assets": [{**asdict(a), "key": a.key} for a in part.assets.values()],
                "findings": [asdict(f) for f in part.findings],
                "checks": [asdict(c) for c in part.checks],
                "gaps": [asdict(g) for g in part.gaps.values()],
            }
        names = {a.id: a.name for a in scan.accounts}
        with self._lock, self._db:
            self._replace(scan.id, account.id, position, rows, names)
            self._write_accounts_one(scan.id, position, asdict(account))
            self._recount(scan.id)

    def save_shared(self, scan: Scan) -> None:
        """Replace the rows that belong to the whole scan: what the scan itself added outside any account."""
        with scan.lock:
            rows = {
                "assets": [],
                "findings": [asdict(f) for f in scan.findings],
                "checks": [asdict(c) for c in scan.checks],
                "gaps": [asdict(g) for g in scan.gaps.values()],
            }
        names = {a.id: a.name for a in scan.accounts}
        with self._lock, self._db:
            self._replace(scan.id, "", _LAST, rows, names)
            self._recount(scan.id)

    def _write_accounts_one(self, scan_id: str, position: int, account: dict) -> None:
        self._db.execute(
            "UPDATE accounts SET status = ?, result = ?, message = ?, regions = ?, blocked = ?, started = ?, "
            "finished = ? WHERE scan_id = ? AND id = ?",
            (
                account["status"],
                account["result"],
                account["message"],
                json.dumps(account["regions"]),
                json.dumps(account["blocked"]),
                account["started"],
                account["finished"],
                scan_id,
                account["id"],
            ),
        )

    def _replace(self, scan_id: str, owner: str, position: int, rows: dict, names: dict[str, str]) -> None:
        for kind in KINDS:
            self._db.execute(f"DELETE FROM {kind} WHERE scan_id = ? AND owner = ?", (scan_id, owner))
        lead = (scan_id, owner, position)

        def hay(*parts) -> str:
            return " ".join(str(p) for p in parts if p).lower()

        # Two accounts can list the same shared resource. The account that comes first in the scan keeps it,
        # whichever finishes first, so that the result does not depend on timing.
        self._db.executemany(
            "INSERT INTO assets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (scan_id, key) DO UPDATE SET owner = excluded.owner, position = excluded.position, "
            "account = excluded.account, region = excluded.region, service = excluded.service, "
            "type = excluded.type, id = excluded.id, arn = excluded.arn, name = excluded.name, "
            "state = excluded.state, created = excluded.created, public = excluded.public, gone = excluded.gone, "
            "category = excluded.category, tags = excluded.tags, details = excluded.details, "
            "haystack = excluded.haystack WHERE excluded.position < assets.position",
            [
                (
                    *lead,
                    a["key"],
                    a["account"],
                    a["region"],
                    a["service"],
                    a["type"],
                    a["id"],
                    a["arn"],
                    a["name"],
                    a["state"],
                    a["created"],
                    None if a["public"] is None else int(bool(a["public"])),
                    int(a["type"] == "instance" and a["state"] in ("terminated", "deleted")),
                    category(a["service"], a["type"]),
                    tags := json.dumps(a["tags"]),
                    details := json.dumps(a["details"], default=str),
                    hay(
                        a["id"],
                        a["arn"],
                        a["name"],
                        a["type"],
                        a["service"],
                        a["account"],
                        names.get(a["account"]),
                        tags,
                        details,
                    ),
                )
                for a in rows["assets"]
            ],
        )
        rank = {level: i for i, level in enumerate(SEVERITIES)}
        self._db.executemany(
            "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    *lead,
                    rank.get(f["severity"], len(rank)),
                    f["severity"],
                    f["category"],
                    f["title"],
                    f["detail"],
                    f["next_step"],
                    f["account"],
                    f["region"],
                    f.get("asset", ""),
                    f.get("asset_name", ""),
                    hay(
                        f["title"],
                        f["detail"],
                        f.get("asset"),
                        f.get("asset_name"),
                        f["account"],
                        names.get(f["account"]),
                    ),
                )
                for f in rows["findings"]
            ],
        )
        self._db.executemany(
            "INSERT INTO checks VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    *lead,
                    c["account"],
                    c["region"],
                    c["source"],
                    c["status"],
                    c.get("note", ""),
                    int(bool(c.get("failing"))),
                )
                for c in rows["checks"]
            ],
        )
        self._db.executemany(
            "INSERT INTO gaps VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    *lead,
                    g["account"],
                    g["region"],
                    g["what"],
                    g["reason"],
                    g["message"],
                    g.get("count", 1),
                    hay(
                        g["what"],
                        g["account"],
                        names.get(g["account"]),
                        g["region"],
                        g["reason"],
                        g["message"],
                    ),
                )
                for g in rows["gaps"]
            ],
        )

    def _recount(self, scan_id: str) -> None:
        self._db.execute(
            "UPDATE scans SET version = version + 1, "
            "assets = (SELECT COUNT(*) FROM assets WHERE scan_id = :id AND gone = 0), "
            "findings = (SELECT COUNT(*) FROM findings WHERE scan_id = :id), "
            "gaps = (SELECT COUNT(*) FROM gaps WHERE scan_id = :id) WHERE id = :id",
            {"id": scan_id},
        )

    def save(self, result: dict) -> str:
        """Save a whole result, as a scan exported as JSON holds it. Returns its ID."""
        if not _ID.fullmatch(str(result.get("id", ""))):
            raise ValueError("This is not a saved AWS Enum scan.")
        accounts = [dict(a) for a in result.get("accounts", [])]
        gaps = result.get("gaps", [])
        for account in accounts:
            if "result" not in account:  # saved before results were graded
                partial = any(g["account"] == account["id"] and unread(g) for g in gaps)
                graded = {"done": "partial" if partial else "complete", "failed": "failed"}
                account["result"] = graded.get(account.get("status"), "")
        names = {a["id"]: a.get("name", "") for a in accounts}
        order = {a["id"]: position for position, a in enumerate(accounts)}
        with self._lock, self._db:
            for kind in (*KINDS, "accounts"):
                self._db.execute(f"DELETE FROM {kind} WHERE scan_id = ?", (result["id"],))
            self._db.execute(
                "INSERT OR REPLACE INTO scans (id, status, message, started, finished, caller, organization, "
                "notices, options) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    result["id"],
                    # Nothing is running a scan that arrives whole.
                    "interrupted" if result.get("status") == "running" else result.get("status", "done"),
                    result.get("message", ""),
                    result.get("started"),
                    result.get("finished"),
                    result.get("caller", ""),
                    result.get("organization", ""),
                    json.dumps(result.get("notices") or []),
                    json.dumps(result.get("options") or {}),
                ),
            )
            self._write_accounts(result["id"], accounts)
            for owner in dict.fromkeys(
                [*order, *(row["account"] for kind in KINDS for row in result.get(kind, []))]
            ):
                rows = {kind: [r for r in result.get(kind, []) if r["account"] == owner] for kind in KINDS}
                for asset in rows["assets"]:
                    asset.setdefault("key", Asset(**{k: v for k, v in asset.items() if k != "key"}).key)
                self._replace(result["id"], owner, order.get(owner, _LAST), rows, names)
            self._recount(result["id"])
        return result["id"]

    def delete(self, scan_id: str) -> None:
        with self._lock, self._db:
            for kind in (*KINDS, "accounts"):
                self._db.execute(f"DELETE FROM {kind} WHERE scan_id = ?", (scan_id,))
            self._db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))

    # --- Reading ---------------------------------------------------------------------------------

    def _import_files(self) -> None:
        """Scans that earlier versions saved as JSON files stay readable. Each is read once; the file is kept."""
        if self._memory:
            return
        with self._lock:
            known = {row[0] for row in self._db.execute("SELECT id FROM scans")}
            for path in self.folder.glob("*.json"):
                if _ID.fullmatch(path.stem) and path.stem not in known:
                    try:
                        saved = json.loads(path.read_text(encoding="utf-8"))
                        if saved.get("id") == path.stem:
                            self.save(saved)
                    except (ValueError, KeyError, TypeError, AttributeError, sqlite3.Error):
                        continue  # not one of ours, or damaged

    def ids(self) -> list[str]:
        self._import_files()
        with self._lock:
            return [row[0] for row in self._db.execute("SELECT id FROM scans ORDER BY id DESC")]

    def describe(self, scan_id: str) -> dict | None:
        """A scan without its results: its state, accounts, counts and how complete it is."""
        if not _ID.fullmatch(scan_id):
            return None
        with self._lock:
            row = self._db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            accounts = [
                {
                    **{k: a[k] for k in ("id", "name", "status", "message", "result", "started", "finished")},
                    "regions": json.loads(a["regions"]),
                    "blocked": json.loads(a["blocked"]),
                }
                for a in self._db.execute(
                    "SELECT * FROM accounts WHERE scan_id = ? ORDER BY position", (scan_id,)
                )
            ]
        return {
            **{
                k: row[k]
                for k in ("id", "status", "message", "started", "finished", "caller", "organization")
            },
            "notices": json.loads(row["notices"] or "[]"),
            "options": json.loads(row["options"] or "{}"),
            "accounts": accounts,
            "integrity": integrity(accounts),
            "counts": {k: row[k] for k in ("assets", "findings", "gaps")},
            "version": row["version"],
        }

    def counts(self, scan_id: str) -> dict:
        with self._lock:
            row = self._db.execute(
                "SELECT assets, findings, gaps FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        return dict(row) if row else {"assets": 0, "findings": 0, "gaps": 0}

    def checked(self, scan_id: str, account: str) -> set[tuple[str, str, str]]:
        """The log sources that already have a result in one account, as (account, region, source)."""
        with self._lock:
            found = self._db.execute(
                "SELECT account, region, source FROM checks WHERE scan_id = ? AND account = ?",
                (scan_id, account),
            )
            return {tuple(row) for row in found}

    @staticmethod
    def _row(kind: str, row: sqlite3.Row) -> dict:
        found = dict(row)
        if kind == "assets":
            found["public"] = None if found["public"] is None else bool(found["public"])
            found["tags"], found["details"] = json.loads(found["tags"]), json.loads(found["details"])
        elif kind == "checks":
            found["failing"] = bool(found["failing"])
        return found

    def rows(self, scan_id: str, kind: str) -> Iterator[dict]:
        """Every row of one kind, a few at a time, so that a large scan is never held in memory whole."""
        last = 0
        while True:
            with self._lock:
                batch = self._db.execute(
                    f"SELECT rowid AS _row, {_COLUMNS[kind]} FROM (SELECT rowid, * FROM {kind} WHERE scan_id = ? "
                    f"ORDER BY {_ORDER[kind]} LIMIT 2000 OFFSET ?)",
                    (scan_id, last),
                ).fetchall()
            for row in batch:
                found = self._row(kind, row)
                del found["_row"]
                yield found
            if len(batch) < 2000:
                return
            last += len(batch)

    def export(self, scan_id: str) -> dict | None:
        """The whole scan as one document, the same shape that earlier versions saved as JSON."""
        result = self.describe(scan_id)
        if result is None:
            return None
        del result["version"]
        for kind in KINDS:
            result[kind] = list(self.rows(scan_id, kind))
        return result

    def export_file(self, scan_id: str, path: Path) -> None:
        """Write the whole scan as JSON, readable only by this person, without holding it all in memory."""
        described = self.describe(scan_id)
        del described["version"]
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            for piece in self.json_pieces(scan_id, described):
                file.write(piece)

    def json_pieces(self, scan_id: str, described: dict) -> Iterator[str]:
        yield json.dumps(described)[:-1]
        for kind in KINDS:
            yield f', "{kind}": ['
            for number, row in enumerate(self.rows(scan_id, kind)):
                yield ("," if number else "") + json.dumps(row)
            yield "]"
        yield "}"

    def load(self, scan_id: str) -> dict | None:
        self._import_files()
        return self.export(scan_id)

    def open_scan(self, scan_id: str) -> Scan | None:
        """A saved scan as an object that can carry on. Its results stay in the store."""
        described = self.describe(scan_id)
        if described is None:
            return None
        scan = Scan(scan_id, described["options"], self)
        for name in ("status", "message", "started", "finished", "caller", "organization", "notices"):
            setattr(scan, name, described[name])
        scan.accounts = [Account(**a) for a in described["accounts"]]
        return scan


def _cell(value) -> str:
    text = json.dumps(value) if isinstance(value, dict | list) else str(value)
    # Names and tags can be set by others. Stop a spreadsheet from running one as a formula.
    return f"'{text}" if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def csv_lines(rows) -> Iterator[str]:
    """CSV text for rows, a piece at a time."""
    out = io.StringIO()
    writer = None
    for row in rows:
        if writer is None:
            writer = csv.DictWriter(out, fieldnames=list(row))
            writer.writeheader()
        writer.writerow({k: "unknown" if v is None else _cell(v) for k, v in row.items()})
        if out.tell() > 64 * 1024:
            yield out.getvalue()
            out.seek(0)
            out.truncate()
    yield out.getvalue()


def to_csv(rows) -> str:
    return "".join(csv_lines(rows))
