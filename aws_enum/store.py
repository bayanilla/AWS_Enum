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

from .model import SEVERITIES, UNREAD, Account, Asset, Gap, Scan, category, integrity, reach

try:
    import fcntl
except ImportError:  # Windows, which has no such lock
    fcntl = None

_ID = re.compile(r"\d{8}-\d{6}-[0-9a-f]{6}")
KINDS = ("assets", "findings", "checks", "gaps")
DATABASE = "aws-enum.db"
# A scan in one of these states has stopped, and can carry on if some account is not finished.
STOPPED = ("interrupted", "paused", "cancelled", "failed", "done")
# Part of what AWS says when an organization policy denies a call, and the gap that stands for closed regions.
_POLICY_BLOCK = "service control policy"
CLOSED_REGIONS = "Regions that are closed to this account"
_SIMULATOR = ("not yet implemented", "notimplementederror")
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
CREATE INDEX IF NOT EXISTS assets_id ON assets (scan_id, id);
CREATE TABLE IF NOT EXISTS findings (
  scan_id TEXT, owner TEXT, position INTEGER, rank INTEGER, severity TEXT, category TEXT, title TEXT,
  detail TEXT, next_step TEXT, account TEXT, region TEXT, asset TEXT, asset_name TEXT, haystack TEXT);
CREATE INDEX IF NOT EXISTS findings_order ON findings (scan_id, rank, title, position);
CREATE INDEX IF NOT EXISTS findings_owner ON findings (scan_id, owner);
CREATE INDEX IF NOT EXISTS findings_asset ON findings (scan_id, asset);
CREATE INDEX IF NOT EXISTS findings_counts ON findings (scan_id, account, category, severity, title);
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
_LISTED = "key, name, id, type, account, region, state, public"
# The addresses the assets table shows, so a page does not carry every asset's full details.
_ADDRESS_KEYS = ("private_ips", "public_ips", "elastic_ips", "private_ip", "public_ip")
_ADDRESSES = "json_object({}) AS addresses".format(
    ", ".join(f"'{k}', json_extract(details, '$.{k}')" for k in _ADDRESS_KEYS)
)
_PUBLIC = {"yes": "public = 1", "no": "public = 0", "unknown": "public IS NULL"}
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
    message = gap["message"].lower()
    if any(words in message for words in _SIMULATOR):
        return False  # the demo's simulator lacks the call. AWS never answers this way.
    return gap["what"] != CLOSED_REGIONS and _POLICY_BLOCK not in message


def _alive(pid: int | None) -> bool:
    """Whether a process exists. Only used where the system has no lock to ask, since a number can be reused."""
    if not pid:
        return False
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
        self._running: dict[str, object] = {}  # scans that this process is running now, and the lock of each
        self._cache: dict[tuple, object] = {}
        if memory:
            self._db = sqlite3.connect(":memory:", check_same_thread=False)
        else:
            self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = self.folder / DATABASE
            # Created first with the right permissions. SQLite gives its side files the same ones.
            os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
            self._db = sqlite3.connect(path, check_same_thread=False, timeout=30)
            self._db.execute("PRAGMA journal_mode=WAL")
            # Each finished account is on disk before the scan goes on, so that losing power loses none of them.
            self._db.execute("PRAGMA synchronous=FULL")
        self._db.row_factory = sqlite3.Row
        with self._lock, self._db:
            self._db.executescript(_SCHEMA)
        self._memory = memory
        self._mark_interrupted()

    # --- Writing ---------------------------------------------------------------------------------

    def claim(self, scan_id: str) -> bool:
        """Say that this process is running a scan. False if another process already is.

        The claim is a lock on a file beside the database. The system lets go of it when the process ends,
        however it ends, so a scan that nobody is running any more is always found out.
        """
        with self._lock:
            if scan_id in self._running:
                return True
            handle = None
            if not self._memory and fcntl:
                path = self.folder / f"{scan_id}.lock"
                handle = os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT, 0o600), "r+")
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    handle.close()
                    return False
            self._running[scan_id] = handle
            return True

    def release(self, scan_id: str) -> None:
        with self._lock:
            handle = self._running.pop(scan_id, None)
            if handle:
                (self.folder / f"{scan_id}.lock").unlink(missing_ok=True)
                handle.close()

    def _abandoned(self, scan_id: str, pid: int | None) -> bool:
        """Whether a scan that is marked as running has no process running it."""
        if scan_id in self._running:
            return False
        if not fcntl:
            return not _alive(pid)
        path = self.folder / f"{scan_id}.lock"
        if not path.exists():
            return True
        with open(path, "r+") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return False  # another process holds it, so the scan is alive
        path.unlink(missing_ok=True)
        return True

    def _mark_interrupted(self) -> None:
        """A scan that was running when its process ended. Its finished accounts are all here."""
        if self._memory:
            return
        with self._lock:
            running = self._db.execute("SELECT id, pid FROM scans WHERE status = 'running'").fetchall()
            abandoned = [row["id"] for row in running if self._abandoned(row["id"], row["pid"])]
            if not abandoned:
                return
            with self._db:
                for scan_id in abandoned:
                    self._db.execute(
                        "UPDATE scans SET status = 'interrupted', message = ?, version = version + 1 WHERE id = ?",
                        (
                            "AWS Enum stopped before this scan finished. Every finished account was kept.",
                            scan_id,
                        ),
                    )
                    self._db.execute(
                        "UPDATE accounts SET status = 'pending', result = '', message = '' "
                        "WHERE scan_id = ? AND status = 'scanning'",
                        (scan_id,),
                    )
                    # A run that was only scanning some accounts again leaves every account with finished
                    # results. Nothing is left to carry on then, so the scan is as finished as it was.
                    self._db.execute(
                        "UPDATE scans SET status = 'done', message = '', "
                        "finished = (SELECT MAX(finished) FROM accounts WHERE scan_id = scans.id) "
                        "WHERE id = ? AND EXISTS (SELECT 1 FROM accounts WHERE scan_id = scans.id) "
                        "AND NOT EXISTS (SELECT 1 FROM accounts WHERE scan_id = scans.id "
                        "AND status != 'done' AND result != 'inactive')",
                        (scan_id,),
                    )

    def update(self, scan: Scan) -> None:
        """Write the scan's own state and that of its accounts. Results are written by save_account."""
        described = scan.describe()
        with self._lock, self._db:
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
            # While an account is not scanned, the scan notes its log sources as unknown (see save_shared).
            # Those notes go where the account now has an answer of its own, in the same step, so that a log
            # source is never counted twice, whenever the run ends.
            answered = (
                ""
                if account.status == "done"
                else (
                    " AND EXISTS (SELECT 1 FROM checks own WHERE own.scan_id = checks.scan_id AND own.owner = "
                    "checks.account AND own.region = checks.region AND own.source = checks.source)"
                )
            )
            self._db.execute(
                f"DELETE FROM checks WHERE scan_id = ? AND owner = '' AND account = ?{answered}",
                (scan.id, account.id),
            )
            self._recount(scan.id)

    def save_shared(self, scan: Scan, checks: bool = True) -> None:
        """Replace the rows that belong to the whole scan: what the scan itself added outside any account.

        Without `checks`, the log sources noted as unknown for accounts that are not scanned yet stay as an
        earlier run left them. A run says so when it starts, and writes them afresh when it ends.
        """
        with scan.lock:
            rows = {
                "assets": [],
                "findings": [asdict(f) for f in scan.findings],
                "checks": [asdict(c) for c in scan.checks],
                "gaps": [asdict(g) for g in scan.gaps.values()],
            }
        names = {a.id: a.name for a in scan.accounts}
        with self._lock, self._db:
            if not checks:
                kept = self._db.execute(
                    "SELECT account, region, source, status, note, failing FROM checks "
                    "WHERE scan_id = ? AND owner = ''",
                    (scan.id,),
                )
                rows["checks"] = [dict(row) for row in kept]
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
                account["result"] = _graded(account, [g for g in gaps if g["account"] == account["id"]])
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
            by_owner: dict[str, dict[str, list]] = {owner: {kind: [] for kind in KINDS} for owner in order}
            for kind in KINDS:
                for row in result.get(kind, []):
                    by_owner.setdefault(row["account"], {k: [] for k in KINDS})[kind].append(row)
            for owner, rows in by_owner.items():
                for asset in rows["assets"]:
                    asset.setdefault("key", Asset(**{k: v for k, v in asset.items() if k != "key"}).key)
                self._replace(result["id"], owner, order.get(owner, _LAST), rows, names)
            self._recount(result["id"])
        return result["id"]

    def delete(self, scan_id: str) -> None:
        """Remove a scan and everything it found, with the file that an earlier version saved it in."""
        if not _ID.fullmatch(scan_id):
            return
        if not self._memory:
            (self.folder / f"{scan_id}.json").unlink(missing_ok=True)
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
        self._mark_interrupted()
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
        """The log sources that a scan of one account gave a result for, as (account, region, source).

        What the scan noted as unknown while the account was not scanned does not count: it is written afresh.
        """
        with self._lock:
            found = self._db.execute(
                "SELECT account, region, source FROM checks WHERE scan_id = ? AND owner = ? AND account = ?",
                (scan_id, account, account),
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
        query = f"SELECT {_COLUMNS[kind]} FROM {kind} WHERE scan_id = ? ORDER BY {_ORDER[kind]}"
        if self._memory:
            # A database in memory has one connection, so read in batches and let others in between.
            offset = 0
            while True:
                batch = self._all(f"{query} LIMIT 2000 OFFSET ?", (scan_id, offset))
                yield from (self._row(kind, row) for row in batch)
                if len(batch) < 2000:
                    return
                offset += len(batch)
        # A reader of its own sees the scan as it was when the export began, and holds up nobody.
        reader = sqlite3.connect(self.folder / DATABASE, check_same_thread=False, timeout=30)
        reader.row_factory = sqlite3.Row
        try:
            for row in reader.execute(query, (scan_id,)):
                yield self._row(kind, row)
        finally:
            reader.close()

    def export(self, scan_id: str) -> dict | None:
        """The whole scan as one document, the same shape that earlier versions saved as JSON."""
        result = self.describe(scan_id)
        if result is None:
            return None
        del result["version"]
        for kind in KINDS:
            result[kind] = list(self.rows(scan_id, kind))
        return result

    def account_rows(self, scan_id: str) -> Iterator[dict]:
        """One row for each account and how far the scan got in it, for a report of how complete the scan is."""
        for account in (self.describe(scan_id) or {"accounts": []})["accounts"]:
            yield {
                "account": account["id"],
                "name": account["name"],
                "result": account["result"] or "not scanned",
                "regions_scanned": len(account["regions"]),
                "regions_closed_by_policy": len(account["blocked"]),
                "note": account["message"],
            }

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

    # --- Reading a page or a summary at a time, for the page ---------------------------------------

    def _cached(self, scan_id: str, name: tuple, make):
        """Summaries of a scan are worked out once, until the scan changes."""
        with self._lock:
            row = self._db.execute("SELECT version FROM scans WHERE id = ?", (scan_id,)).fetchone()
            key = (scan_id, row[0] if row else None, *name)
            if key not in self._cache:
                if len(self._cache) > 200:
                    self._cache.clear()
                self._cache[key] = make()
            return self._cache[key]

    def _all(self, sql: str, params=()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, tuple(params)).fetchall()

    @staticmethod
    def _filter(kind: str, scan_id: str, wanted: dict, text: bool = True) -> tuple[str, list]:
        """The WHERE clause for the filters that the page offers. Values are always passed apart from the SQL."""
        clauses, params = ["scan_id = ?"], [scan_id]

        def equal(column: str, value) -> None:
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)

        equal("account", wanted.get("account"))
        equal("region", wanted.get("region"))
        if kind == "assets":
            equal("type", wanted.get("type"))
            equal("category", wanted.get("category"))
            if wanted.get("public") in _PUBLIC:
                clauses.append(_PUBLIC[wanted["public"]])
        elif kind == "findings":
            equal("title", wanted.get("title"))
            levels = ["critical", "high"] if wanted.get("severity") == "urgent" else [wanted.get("severity")]
            if levels[0]:
                clauses.append(f"severity IN ({', '.join('?' * len(levels))})")
                params += levels
            areas = [a for a in wanted.get("areas") or [] if a]
            if areas:
                clauses.append(f"category IN ({', '.join('?' * len(areas))})")
                params += areas
        elif kind == "checks":
            equal("source", wanted.get("source"))
        if text and kind != "checks":
            for word in str(wanted.get("text") or "").lower().split()[:12]:
                clauses.append("haystack LIKE ? ESCAPE '\\'")
                params.append("%" + re.sub(r"([\\%_])", r"\\\1", word) + "%")
        return " AND ".join(clauses), params

    def assets(self, scan_id: str, wanted: dict, offset: int = 0, limit: int = 200) -> dict:
        """One page of the assets that match. A deleted instance is not counted, but a search still finds it."""
        where, params = self._filter("assets", scan_id, wanted)
        searching = bool(str(wanted.get("text") or "").strip())
        if wanted.get("gone"):
            where += " AND gone = 1"
        elif not searching:
            where += " AND gone = 0"
        total, deleted = self._all(
            f"SELECT COUNT(*), COALESCE(SUM(gone), 0) FROM assets WHERE {where}", params
        )[0]
        hidden = 0
        if not wanted.get("gone") and not searching:
            place, place_params = self._filter(
                "assets", scan_id, {k: wanted.get(k) for k in ("account", "region")}
            )
            hidden = self._all(f"SELECT COUNT(*) FROM assets WHERE {place} AND gone = 1", place_params)[0][0]
        rows = self._all(
            f"SELECT {_LISTED}, {_ADDRESSES} FROM assets WHERE {where} ORDER BY {_ORDER['assets']} LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        listed = []
        for row in rows:
            found = self._listed(row)
            addresses = json.loads(found.pop("addresses"))
            found["details"] = {k: v for k, v in addresses.items() if v is not None}
            listed.append(found)
        self._add_flags(scan_id, listed)
        return {"total": total, "deleted": deleted, "hidden": hidden, "rows": listed}

    def _add_flags(self, scan_id: str, rows: list[dict]) -> None:
        """Give each asset with findings a `flags` entry: its worst severity, how many, and their titles."""
        if not rows:
            return
        marks = ", ".join("?" * len(rows))
        found = self._all(
            f"SELECT asset, severity, title FROM findings WHERE scan_id = ? AND asset IN ({marks}) "
            f"ORDER BY {_ORDER['findings']}",
            [scan_id, *(r["key"] for r in rows)],
        )
        flags: dict[str, dict] = {}
        for asset, severity, title in found:
            flag = flags.setdefault(asset, {"worst": severity, "count": 0, "titles": []})
            flag["count"] += 1
            flag["titles"].append(f"{severity.capitalize()}: {title}")
        for r in rows:
            if r["key"] in flags:
                r["flags"] = flags[r["key"]]

    @staticmethod
    def _listed(row: sqlite3.Row) -> dict:
        found = dict(row)
        found["public"] = None if found["public"] is None else bool(found["public"])
        found["reach"] = reach(found["type"], found["public"])
        return found

    def asset(self, scan_id: str, key: str) -> dict | None:
        """One asset with what its drawer shows: its findings, and the security groups whose rules apply to it."""
        rows = self._all(
            f"SELECT {_COLUMNS['assets']} FROM assets WHERE scan_id = ? AND key = ?", (scan_id, key)
        )
        if not rows:
            return None
        asset = self._row("assets", rows[0])
        asset["reach"] = reach(asset["type"], asset["public"])
        findings = self._all(
            f"SELECT {_COLUMNS['findings']} FROM findings WHERE scan_id = ? AND asset = ? ORDER BY {_ORDER['findings']}",
            (scan_id, key),
        )
        users = [asset]
        if asset["type"] != "security group":
            # An instance names the groups of its main network interface only, so add those of its other ones.
            interfaces = self._all(
                f"SELECT {_COLUMNS['assets']} FROM assets WHERE scan_id = ? AND account = ? AND region = ? "
                "AND type = 'network interface' AND details LIKE ? ESCAPE '\\'",
                (
                    scan_id,
                    asset["account"],
                    asset["region"],
                    "%" + re.sub(r"([\\%_])", r"\\\1", asset["id"]) + "%",
                ),
            )
            users += [
                i
                for i in map(lambda r: self._row("assets", r), interfaces)
                if i["details"].get("attached_to") == asset["id"]
            ]
        ids = [asset["id"]] if asset["type"] == "security group" else []
        for user in users[0 if not ids else 1 :]:
            ids += [g for g in user["details"].get("security_groups") or [] if g not in ids]
        groups = self._groups(scan_id, ids)
        sources = {
            rule.get("source")
            for group in groups.values()
            for rule in group["details"].get("inbound_rules") or []
            if str(rule.get("source", "")).startswith("sg-")
        }
        named = self._groups(scan_id, sorted(sources - set(groups)))
        return {
            "asset": asset,
            "findings": [dict(f) for f in findings],
            "group_ids": ids,
            "groups": groups,
            "group_names": {i: {"key": g["key"], "name": g["name"]} for i, g in {**named, **groups}.items()},
        }

    def _groups(self, scan_id: str, ids: list[str]) -> dict[str, dict]:
        if not ids:
            return {}
        rows = self._all(
            f"SELECT {_COLUMNS['assets']} FROM assets WHERE scan_id = ? AND id IN ({', '.join('?' * len(ids))}) "
            f"AND type = 'security group' ORDER BY {_ORDER['assets']}",
            (scan_id, *ids),
        )
        found: dict[str, dict] = {}
        for row in rows:
            found.setdefault(row["id"], self._row("assets", row))
        return found

    def named(self, scan_id: str, words, limit: int = 50) -> list[dict]:
        """The assets that have one of these words as their ID, name or ARN, whatever the case of its letters.

        The search box asks which assets match some words. The assistant asks the opposite, which assets a
        question mentions, and cannot read every asset of a large scan to find out.
        """
        wanted = json.dumps(sorted({str(word).lower() for word in words if word}))
        found = self._all(
            f"WITH wanted AS (SELECT value FROM json_each(?)) SELECT {_LISTED}, arn FROM assets "
            "WHERE scan_id = ? AND (lower(id) IN wanted OR lower(name) IN wanted OR lower(arn) IN wanted) "
            f"ORDER BY {_ORDER['assets']} LIMIT ?",
            (wanted, scan_id, limit),
        )
        return [self._listed(row) for row in found]

    def finding_groups(self, scan_id: str, wanted: dict) -> dict:
        """Findings that match, as one line for each severity and title, and how many assets could not be told."""
        where, params = self._filter("findings", scan_id, wanted)
        rows = self._all(
            "SELECT severity, title, MIN(category) AS category, COUNT(*) AS count, MIN(detail) AS detail, "
            "MIN(NULLIF(asset_name, '')) AS asset_name, COUNT(DISTINCT NULLIF(asset, '')) AS assets, "
            "MIN(detail) = MAX(detail) AS same_detail, MIN(next_step) AS next_step, "
            f"SUM(category = 'identity') AS identity FROM findings WHERE {where} "
            "GROUP BY rank, title ORDER BY rank, MIN(position), title",
            params,
        )
        place, place_params = self._filter(
            "assets", scan_id, {k: wanted.get(k) for k in ("account", "region")}
        )
        unsure = self._all(f"SELECT COUNT(*) FROM assets WHERE {place} AND public IS NULL", place_params)[0][
            0
        ]
        groups = [{**dict(r), "same_detail": bool(r["same_detail"])} for r in rows]
        return {
            "total": sum(g["count"] for g in groups),
            "identity": any(g.pop("identity") for g in groups),
            "unsure": unsure,
            "groups": groups,
        }

    def findings(self, scan_id: str, wanted: dict, offset: int = 0, limit: int = 500) -> dict:
        where, params = self._filter("findings", scan_id, wanted)
        total = self._all(f"SELECT COUNT(*) FROM findings WHERE {where}", params)[0][0]
        rows = self._all(
            f"SELECT {_COLUMNS['findings']} FROM findings WHERE {where} ORDER BY {_ORDER['findings']} "
            "LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        return {"total": total, "rows": [dict(r) for r in rows]}

    def places(self, scan_id: str, wanted: dict, offset: int = 0, limit: int = 200) -> dict:
        """Log sources for one page of places, a place being one region of one account."""
        where, params = self._filter(
            "checks", scan_id, {"account": wanted.get("account"), "region": wanted.get("region")}
        )
        total = self._all(
            f"SELECT COUNT(*) FROM (SELECT 1 FROM checks WHERE {where} GROUP BY account, region)", params
        )[0][0]
        page = self._all(
            f"SELECT account, region FROM checks WHERE {where} GROUP BY account, region "
            "ORDER BY account, region LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        found = {
            (p["account"], p["region"]): {"account": p["account"], "region": p["region"], "checks": {}}
            for p in page
        }
        if page:
            first, last = tuple(page[0]), tuple(page[-1])
            for row in self._all(
                f"SELECT {_COLUMNS['checks']} FROM checks WHERE {where} AND (account, region) >= (?, ?) "
                "AND (account, region) <= (?, ?) ORDER BY position, rowid",
                [*params, *first, *last],
            ):
                check = self._row("checks", row)
                found[check["account"], check["region"]]["checks"][check["source"]] = check
        return {"total": total, "rows": list(found.values())}

    def gaps(self, scan_id: str, wanted: dict, offset: int = 0, limit: int = 200) -> dict:
        where, params = self._filter("gaps", scan_id, wanted)
        plain, plain_params = self._filter("gaps", scan_id, wanted, text=False)
        rows = self._all(
            f"SELECT {_COLUMNS['gaps']} FROM gaps WHERE {where} ORDER BY {_ORDER['gaps']} LIMIT ? OFFSET ?",
            [*params, limit, offset],
        )
        return {
            "total": self._all(f"SELECT COUNT(*) FROM gaps WHERE {where}", params)[0][0],
            "without_search": self._all(f"SELECT COUNT(*) FROM gaps WHERE {plain}", plain_params)[0][0],
            "rows": [dict(r) for r in rows],
        }

    def facets(self, scan_id: str) -> dict:
        """The regions and types that the filters offer."""

        def make():
            base = "FROM assets WHERE scan_id = ?"
            return {
                "regions": sorted(
                    r[0] for r in self._all(f"SELECT DISTINCT region {base}", (scan_id,)) if r[0]
                ),
                "types": sorted(r[0] for r in self._all(f"SELECT DISTINCT type {base}", (scan_id,)) if r[0]),
            }

        return self._cached(scan_id, ("facets",), make)

    def summary(self, scan_id: str, account: str = "") -> dict:
        """Everything the Overview shows, counted here so that the page never needs the whole scan."""
        return self._cached(scan_id, ("summary", account), lambda: self._summary(scan_id, account))

    def _summary(self, scan_id: str, account: str) -> dict:
        wanted = {"account": account}
        where, params = self._filter("assets", scan_id, wanted)
        several = (
            not account and self._all("SELECT COUNT(*) FROM accounts WHERE scan_id = ?", (scan_id,))[0][0] > 1
        )
        by = "account" if several else "region"

        # One pass over the counting index gives every way the Overview cuts the assets.
        cuts = {name: {} for name in ("category", "type", "place", "public_type")}
        place_categories: dict[str, dict[str, int]] = {}
        total = public = unsure = 0
        for row in self._all(
            f"SELECT {by} AS place, type, category, public, COUNT(*) AS n FROM assets WHERE {where} AND gone = 0 "
            f"GROUP BY {by}, type, category, public",
            params,
        ):
            n = row["n"]
            total += n
            public += n if row["public"] else 0
            unsure += n if row["public"] is None else 0
            for name, value in (
                ("category", row["category"]),
                ("type", row["type"]),
                ("place", row["place"]),
            ):
                cuts[name][value] = cuts[name].get(value, 0) + n
            if row["public"]:
                cuts["public_type"][row["type"]] = cuts["public_type"].get(row["type"], 0) + n
            of_place = place_categories.setdefault(row["place"], {})
            of_place[row["category"]] = of_place.get(row["category"], 0) + n

        def ranked(counts: dict) -> list:
            return sorted(counts.items(), key=lambda item: (-item[1], str(item[0])))

        places = ranked(cuts["place"])
        where, params = self._filter("findings", scan_id, wanted)
        by_area: dict[str, dict[str, int]] = {}
        by_severity: dict[str, int] = {}
        for row in self._all(
            f"SELECT category, severity, COUNT(*) AS n FROM findings WHERE {where} GROUP BY category, severity",
            params,
        ):
            by_area.setdefault(row["category"], {})[row["severity"]] = row["n"]
            by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + row["n"]
        first = self._all(
            "SELECT severity, title, MIN(category) AS category, COUNT(*) AS count FROM findings "
            f"WHERE {where} AND severity IN ('critical', 'high', 'medium') GROUP BY rank, title "
            "ORDER BY rank, MIN(position), title",
            params,
        )

        where, params = self._filter("checks", scan_id, wanted)
        by_source: dict[str, dict[str, int]] = {}
        matrix: dict[str, dict[str, dict[str, int]]] = {}
        for row in self._all(
            f"SELECT {by} AS place, source, status, COUNT(*) AS n FROM checks WHERE {where} "
            f"GROUP BY {by}, source, status",
            params,
        ):
            of_source = by_source.setdefault(row["source"], {})
            of_source[row["status"]] = of_source.get(row["status"], 0) + row["n"]
            matrix.setdefault(row["place"], {}).setdefault(row["source"], {})[row["status"]] = row["n"]

        where, params = self._filter("gaps", scan_id, wanted)
        return {
            "by": by,
            "assets": {
                "total": total,
                "public": public,
                "unsure": unsure,
                "by_category": cuts["category"],
                "by_type": ranked(cuts["type"]),
                "by_place": places,
                "public_by_type": ranked(cuts["public_type"]),
                "place_categories": {place: place_categories[place] for place, _ in places[:8]},
            },
            "findings": {
                "total": sum(by_severity.values()),
                "by_severity": by_severity,
                "by_area": by_area,
                "first": [dict(r) for r in first],
            },
            "checks": {"by_source": by_source, "matrix": matrix},
            "gaps": self._all(f"SELECT COUNT(*) FROM gaps WHERE {where}", params)[0][0],
        }

    def evidence(self, scan_id: str, source: str, account: str, region: str = "") -> dict:
        """What stands behind one cell of the readiness matrix, and what it leaves uncovered."""
        where, params = self._filter(
            "checks", scan_id, {"account": account, "region": region, "source": source}
        )
        checks = [
            self._row("checks", r)
            for r in self._all(
                f"SELECT {_COLUMNS['checks']} FROM checks WHERE {where} ORDER BY region", params
            )
        ]
        word = {"Host access": "Systems Manager"}.get(source, source)  # what the findings call each source
        related = self._all(
            f"SELECT {_COLUMNS['findings']} FROM findings WHERE scan_id = ? AND account = ? "
            "AND category = 'visibility' AND instr(title, ?) > 0"
            + (" AND region IN (?, 'multiple')" if region else "")
            + f" ORDER BY {_ORDER['findings']}",
            (scan_id, account, word, *([region] if region else [])),
        )
        falling = {c["region"]: c for c in checks if c["status"] in ("off", "partial")}
        named = None
        regions = []
        if falling:
            marks = ", ".join("?" * len(falling))
            here = f"scan_id = ? AND account = ? AND gone = 0 AND region IN ({marks})"
            here_params = (scan_id, account, *falling)
            types = {
                "VPC flow logs": ("vpc", "subnet", "network interface"),
                "Host access": ("instance",),
            }.get(source)
            if types:
                candidates = self._all(
                    f"SELECT {_COLUMNS['assets']} FROM assets WHERE {here} AND type IN "
                    f"({', '.join('?' * len(types))}) ORDER BY {_ORDER['assets']}",
                    (*here_params, *types),
                )
                candidates = [self._row("assets", r) for r in candidates]
                if source == "VPC flow logs":
                    named = [a for a in candidates if a["id"] in falling[a["region"]]["note"]]
                else:
                    named = [a for a in candidates if a["details"].get("systems_manager_online") is False]
            counts = dict(
                self._all(f"SELECT region, COUNT(*) FROM assets WHERE {here} GROUP BY region", here_params)
            )
            regions = [{"region": r, "assets": counts.get(r, 0)} for r in sorted(falling)]
        return {
            "checks": checks,
            "findings": [dict(f) for f in related],
            "named": None if named is None else [{k: a[k] for k in _LISTED.split(", ")} for a in named[:500]],
            "named_total": len(named or []),
            "regions": regions,
        }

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


def _graded(account: dict, gaps: list[dict]) -> str:
    """How far the scan of an account got, for a scan that was saved before each account had a result.

    Earlier versions marked an account as done or failed, and said why in its message and in a gap.
    """
    if account.get("status") == "done":
        return "partial" if any(unread(g) for g in gaps) else "complete"
    if account.get("status") != "failed":
        return ""  # the scan ended before it reached the account
    message = account.get("message") or ""
    if message == "Stopped before it finished.":
        return "stopped"
    whole = [g for g in gaps if g["what"] == "Whole account"]
    if not whole and re.fullmatch(r"The account is \w+\.", message):
        return "inactive"  # suspended or closed
    return "denied" if any(g["reason"] == "denied" for g in whole) else "failed"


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
