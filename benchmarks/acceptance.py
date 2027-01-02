"""Acceptance checks for large organizations, on a simulated organization.

    python benchmarks/acceptance.py scale --accounts 100
    python benchmarks/acceptance.py recovery --accounts 25
    python benchmarks/acceptance.py same --accounts 25

`scale` scans the organization and reports time, memory, and whether every account got the right findings.
`recovery` kills the scan part way, carries on in a new process, and compares with a scan that was never
interrupted. `same` compares one account at a time with several at once.

The AWS side is moto, in memory. Times show the tool's own work, not AWS response times or throttling.
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import simulate  # noqa: E402
from moto.moto_api._internal import mock_random  # noqa: E402

from aws_enum import demo, scanner  # noqa: E402
from aws_enum.store import DATABASE, Store  # noqa: E402


def build(accounts: int) -> dict[str, str]:
    """The same organization every time, with the same IDs, so that two processes can scan the same thing."""
    mock_random.seed(20270101)
    demo.start_empty()
    return simulate.build(accounts)


def options(at_once: int) -> scanner.Options:
    return scanner.Options(
        organization=True, role=demo.ROLE, regions=simulate.REGIONS, accounts_at_once=at_once
    )


def identity(result: dict) -> dict[str, Counter]:
    """What a scan found, in a form that two builds of the simulation share.

    Times differ each time the simulation is built. So do the IDs of each account's default network, which
    moto makes up when it is first asked, so an asset counts by its name only where it was given one.
    """

    def named(asset: dict) -> tuple:
        name = (
            asset["name"]
            if asset["name"] != asset["id"] and not asset["id"].startswith(asset["name"])
            else ""
        )
        return (asset["account"], asset["region"], asset["service"], asset["type"], name, asset["public"])

    return {
        "assets": Counter(named(a) for a in result["assets"]),
        "findings": Counter(
            (f["account"], f["severity"], f["title"], f["asset_name"]) for f in result["findings"]
        ),
        "checks": Counter((c["account"], c["region"], c["source"], c["status"]) for c in result["checks"]),
        "gaps": Counter((g["account"], g["region"], g["what"], g["reason"]) for g in result["gaps"]),
    }


def twice(result: dict) -> int:
    """Rows that are in the results more than once, which a resumed scan must never cause."""
    keys = Counter(a["key"] for a in result["assets"])
    findings = Counter(json.dumps(f, sort_keys=True) for f in result["findings"])
    checks = Counter((c["account"], c["region"], c["source"]) for c in result["checks"])
    gaps = Counter((g["account"], g["region"], g["what"], g["reason"]) for g in result["gaps"])
    return sum(n - 1 for counts in (keys, findings, checks, gaps) for n in counts.values() if n > 1)


def report(store: Store, scan_id: str, kinds: dict[str, str]) -> dict:
    result = store.export(scan_id)
    return {
        "status": result["status"],
        "accounts": len(result["accounts"]),
        "accounts_fully_scanned": result["integrity"]["complete"],
        "assets": len(result["assets"]),
        "findings": len(result["findings"]),
        "accounts_with_wrong_findings": len(simulate.wrong_accounts(result, kinds)),
        "rows_saved_twice": twice(result),
    }


def scale(args) -> int:
    kinds = build(args.accounts)
    with tempfile.TemporaryDirectory() as folder:
        store = Store(Path(folder))
        began = time.perf_counter()
        scan = scanner.run(scanner.new_scan(options(args.at_once)), options(args.at_once), store=store)
        seconds = time.perf_counter() - began
        began = time.perf_counter()
        store.summary(scan.id), store.assets(scan.id, {}), store.finding_groups(scan.id, {})
        first_screen = time.perf_counter() - began
        found = report(store, scan.id, kinds)
        megabytes = sum(p.stat().st_size for p in Path(folder).iterdir()) / 1e6
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (
        1024 if sys.platform != "darwin" else 1024 * 1024
    )
    found |= {
        "accounts_at_once": args.at_once,
        "seconds_to_scan": round(seconds, 1),
        "seconds_for_first_screen": round(first_screen, 3),
        "peak_memory_mb": round(peak),
        "database_mb": round(megabytes, 1),
    }
    print(json.dumps(found, indent=2))
    ok = (
        found["status"] == "done"
        and not found["accounts_with_wrong_findings"]
        and not found["rows_saved_twice"]
    )
    return 0 if ok and found["accounts_fully_scanned"] == found["accounts"] else 1


def _child(args) -> int:
    """One process of the recovery check: start a scan and die part way, or carry one on."""
    kinds = build(args.accounts)
    store = Store(Path(args.folder))
    if args.child == "start":
        finished = []
        real = store.save_account

        def save_then_die(scan, account, part):
            real(scan, account, part)
            finished.append(account.id)
            if len(finished) >= args.die_after:
                os._exit(9)  # no clean-up of any kind, as when the computer loses power

        store.save_account = save_then_die
        scanner.run(scanner.new_scan(options(args.at_once)), options(args.at_once), store=store)
        return 1  # it should have died
    scanned = []
    real_scan = scanner._scan_account

    def count(part, session, account, *rest):
        scanned.append(account.id)
        return real_scan(part, session, account, *rest)

    scanner._scan_account = count
    before = 0
    if args.child == "resume":
        scan_id = store.ids()[0]
        described = store.describe(scan_id)
        before = sum(a["status"] == "done" for a in described["accounts"])
        assert described["status"] == "interrupted", described["status"]
        scanner.resume(store.open_scan(scan_id), scanner.resume_options(described), store=store)
    else:
        scan_id = scanner.run(scanner.new_scan(options(args.at_once)), options(args.at_once), store=store).id
    found = report(store, scan_id, kinds)
    found |= {"accounts_finished_before": before, "accounts_scanned_now": len(scanned)}
    Path(args.folder, "report.json").write_text(
        json.dumps(
            {
                "report": found,
                "identity": {
                    k: sorted(map(str, v.elements())) for k, v in identity(store.export(scan_id)).items()
                },
            }
        )
    )
    return 0


def recovery(args) -> int:
    def child(kind: str, folder: str) -> dict:
        command = [
            sys.executable,
            __file__,
            "recovery",
            "--accounts",
            str(args.accounts),
            "--at-once",
            str(args.at_once),
            "--child",
            kind,
            "--folder",
            folder,
            "--die-after",
            str(args.die_after or args.accounts // 2),
        ]
        code = subprocess.run(command).returncode
        if kind == "start":
            assert code == 9, f"the scan was meant to be killed, and ended with {code}"
            assert (Path(folder) / DATABASE).exists()
            return {}
        assert code == 0, code
        return json.loads(Path(folder, "report.json").read_text())

    with tempfile.TemporaryDirectory() as interrupted, tempfile.TemporaryDirectory() as straight:
        child("start", interrupted)
        resumed = child("resume", interrupted)
        whole = child("whole", straight)
    same = resumed["identity"] == whole["identity"]
    found = resumed["report"] | {
        "accounts_killed_after": args.die_after or args.accounts // 2,
        "same_as_a_scan_that_was_never_interrupted": same,
    }
    print(json.dumps(found, indent=2))
    kept = found["accounts_finished_before"] >= found["accounts_killed_after"]
    not_repeated = found["accounts_scanned_now"] == found["accounts"] - found["accounts_finished_before"]
    return (
        0
        if same and kept and not_repeated and not found["rows_saved_twice"] and found["status"] == "done"
        else 1
    )


def same(args) -> int:
    kinds = build(args.accounts)
    store = Store(memory=True)
    found = {}
    for at_once in (1, args.at_once):
        scan = scanner.run(scanner.new_scan(options(at_once)), options(at_once), store=store)
        found[at_once] = simulate.fingerprint(store.export(scan.id))
        time.sleep(1.1)  # scan IDs are made from the time
    identical = found[1] == found[args.at_once]
    print(
        json.dumps(
            {"accounts": len(kinds), f"one_at_a_time_and_{args.at_once}_at_once_are_identical": identical},
            indent=2,
        )
    )
    return 0 if identical else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("check", choices=("scale", "recovery", "same"))
    parser.add_argument(
        "--accounts", type=int, default=25, help="member accounts, besides the management account"
    )
    parser.add_argument("--at-once", type=int, default=scanner.ACCOUNTS_AT_ONCE)
    parser.add_argument(
        "--die-after", type=int, default=0, help="recovery: kill the scan after this many accounts"
    )
    parser.add_argument("--child", default="", help=argparse.SUPPRESS)
    parser.add_argument("--folder", default="", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        return _child(args)
    return {"scale": scale, "recovery": recovery, "same": same}[args.check](args)


if __name__ == "__main__":
    sys.exit(main())
