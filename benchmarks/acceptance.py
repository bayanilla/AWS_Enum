"""Acceptance checks for large organizations, on a simulated organization.

    python benchmarks/acceptance.py scale --accounts 100
    python benchmarks/acceptance.py recovery --accounts 25
    python benchmarks/acceptance.py expiry --accounts 25
    python benchmarks/acceptance.py same --accounts 25
    python benchmarks/acceptance.py large --hosts 1600

`scale` scans the organization and reports time, memory, and whether every account got the right findings.
`recovery` interrupts one scan three times, each in a new process: killed, stopped, and killed again. It checks
what is saved after each, carries on, and compares the end result with a scan that was never interrupted.
`expiry` lets the sign-in run out twice during one scan, signs in again each time, and compares the same way.
`same` compares one account at a time with several at once.
`large` scans one account with many resources (`--hosts`), and reports whether all of them were found and how
long the tool's own work took.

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
    """One process of the recovery check: start or carry on a scan, and perhaps end part way.

    `--die-after` ends the process with no clean-up once that many more accounts are saved, as when the
    computer loses power. `--stop-after` stops the scan the way the Stop button does.
    """
    kinds = build(args.accounts)
    store = Store(Path(args.folder))
    stages = Path(args.folder, "stages.json")
    scanned, saved, running = [], [], {}
    real_scan, real_save = scanner._scan_account, store.save_account

    def count(part, session, account, *rest):
        scanned.append(account.id)
        return real_scan(part, session, account, *rest)

    def save(scan, account, part):
        real_save(scan, account, part)
        saved.append(account.id)
        if args.die_after and len(saved) >= args.die_after:
            os._exit(9)
        if args.stop_after and len(saved) >= args.stop_after:
            running["scan"].cancelled.set()

    scanner._scan_account, store.save_account = count, save
    before = 0
    if args.child == "carry":
        scan_id = store.ids()[0]
        described = store.describe(scan_id)
        # What the run before this one left behind, before anything is added to it.
        left = store.export(scan_id)
        done = sorted(a["id"] for a in described["accounts"] if a["status"] == "done")
        found = json.loads(stages.read_text()) if stages.exists() else []
        found.append(
            {
                "status": described["status"],
                "accounts_finished": len(done),
                "finished": done,
                "rows_saved_twice": twice(left),
                "accounts_with_wrong_findings": len(
                    simulate.wrong_accounts(left, {k: v for k, v in kinds.items() if k in done})
                ),
            }
        )
        stages.write_text(json.dumps(found))
        before = len(done)
        assert scanner.resumable(described), described["status"]
        running["scan"] = store.open_scan(scan_id)
        scanner.resume(running["scan"], scanner.resume_options(described), store=store)
    else:
        running["scan"] = scanner.new_scan(options(args.at_once))
        scan_id = scanner.run(running["scan"], options(args.at_once), store=store).id
    if args.die_after:
        return 1  # it should have died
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
    """Interrupt one scan three times, carry it on each time, and compare it with a scan that ran straight.

    It is killed, then stopped the way the Stop button stops it, then killed again. What is saved is checked
    after each of them, before anything is added.
    """
    share = args.die_after or max(1, args.accounts // 4)

    def child(kind: str, folder: str, die: int = 0, stop: int = 0) -> dict:
        command = [sys.executable, __file__, "recovery", "--child", kind, "--folder", folder]
        command += ["--accounts", str(args.accounts), "--at-once", str(args.at_once)]
        command += ["--die-after", str(die), "--stop-after", str(stop)]
        code = subprocess.run(command).returncode
        if die:
            assert code == 9, f"the scan was meant to be killed, and ended with {code}"
            assert (Path(folder) / DATABASE).exists()
            return {}
        assert code == 0, code
        return json.loads(Path(folder, "report.json").read_text())

    with tempfile.TemporaryDirectory() as interrupted, tempfile.TemporaryDirectory() as straight:
        child("start", interrupted, die=share)
        child("carry", interrupted, stop=share)
        child("carry", interrupted, die=share)
        resumed = child("carry", interrupted)
        stages = json.loads(Path(interrupted, "stages.json").read_text())
        whole = child("whole", straight)
    same = resumed["identity"] == whole["identity"]
    how = ("killed", "stopped", "killed")
    kept = all(
        set(one["finished"]) <= set(next_["finished"]) for one, next_ in zip(stages, stages[1:], strict=False)
    )
    grew = all(
        next_["accounts_finished"] >= one["accounts_finished"] + share
        for one, next_ in zip(stages, stages[1:], strict=False)
    )
    found = resumed["report"] | {
        "interrupted": [
            {
                "how": how[i],
                "status_found": stage["status"],
                "accounts_finished": stage["accounts_finished"],
                "rows_saved_twice": stage["rows_saved_twice"],
                "accounts_with_wrong_findings": stage["accounts_with_wrong_findings"],
            }
            for i, stage in enumerate(stages)
        ],
        "every_finished_account_was_kept": kept,
        "same_as_a_scan_that_was_never_interrupted": same,
    }
    print(json.dumps(found, indent=2))
    clean = not any(stage["rows_saved_twice"] or stage["accounts_with_wrong_findings"] for stage in stages)
    states = [stage["status"] for stage in stages] == ["interrupted", "cancelled", "interrupted"]
    not_repeated = found["accounts_scanned_now"] == found["accounts"] - found["accounts_finished_before"]
    ok = same and kept and grew and clean and states and not_repeated
    return (
        0
        if ok
        and stages[0]["accounts_finished"] >= share
        and not found["rows_saved_twice"]
        and found["status"] == "done"
        else 1
    )


def expiry(args) -> int:
    """Let the sign-in run out twice during one scan, sign in again each time, and carry on.

    The first time AWS refuses every call, as when pasted keys run out. The second time it refuses only the
    calls made with the sign-in itself, as when a single sign-on session ends while the role sessions of the
    accounts under way still work. Both times the scan must pause, keep every finished account and nothing of
    the accounts that were under way, and end the same as a scan that never lost its sign-in.
    """
    share = args.die_after or max(1, args.accounts // 4)
    # Accounts must be left to start when the sign-in runs out the second time, or nothing is refused.
    if 2 * (share + args.at_once) > args.accounts:
        sys.exit(f"expiry needs more accounts than {2 * (share + args.at_once)}, or a smaller --die-after")
    kinds = build(args.accounts)
    chosen = options(args.at_once)
    straight = Store(memory=True)
    expected = simulate.fingerprint(
        straight.export(scanner.run(scanner.new_scan(chosen), chosen, store=straight).id)
    )
    time.sleep(1.1)  # scan IDs are made from the time
    aws = simulate.expire()
    with tempfile.TemporaryDirectory() as folder:
        store = Store(Path(folder))
        saved, begun, plan = [], [], {"refuse": "", "after": 0}
        real_scan, real_save = scanner._scan_account, store.save_account

        def count(part, session, account, *rest):
            begun.append(account.id)
            return real_scan(part, session, account, *rest)

        def save(scan, account, part):
            real_save(scan, account, part)
            saved.append(account.id)
            if plan["refuse"] and len(saved) >= plan["after"]:
                aws["what"] = plan["refuse"]

        scanner._scan_account, store.save_account = count, save
        stages = []
        scan = scanner.new_scan(chosen)
        for refuse in ("all", "sign-in", ""):
            plan["refuse"], plan["after"] = refuse, len(saved) + share
            if stages:
                aws["what"] = ""  # signed in again
                described = store.describe(scan.id)
                assert scanner.resumable(described), described["status"]
                scan = store.open_scan(scan.id)
                scanner.resume(scan, scanner.resume_options(described), store=store)
            else:
                scanner.run(scan, chosen, store=store)
            if not refuse:
                break
            described, left = store.describe(scan.id), store.export(scan.id)
            done = {a["id"] for a in described["accounts"] if a["status"] == "done"}
            stages.append(
                {
                    "aws_refused": "every call" if refuse == "all" else "calls made with the sign-in itself",
                    "status_found": described["status"],
                    "accounts_finished": len(done),
                    "accounts_set_aside": len(set(begun) - done),
                    "rows_kept_from_accounts_set_aside": sum(
                        row["account"] not in done for kind in ("assets", "findings") for row in left[kind]
                    ),
                    "rows_saved_twice": twice(left),
                    "accounts_with_wrong_findings": len(
                        simulate.wrong_accounts(left, {k: v for k, v in kinds.items() if k in done})
                    ),
                }
            )
        found = report(store, scan.id, kinds)
        same = simulate.fingerprint(store.export(scan.id)) == expected
    found |= {
        "sign_in_ran_out": stages,
        "accounts_saved_more_than_once": len(saved) - len(set(saved)),
        "same_as_a_scan_that_never_lost_its_sign_in": same,
    }
    print(json.dumps(found, indent=2))
    paused = all(
        stage["status_found"] == "paused"
        and not stage["rows_kept_from_accounts_set_aside"]
        and not stage["rows_saved_twice"]
        and not stage["accounts_with_wrong_findings"]
        for stage in stages
    )
    grew = stages[0]["accounts_finished"] >= share and (
        stages[1]["accounts_finished"] >= stages[0]["accounts_finished"] + share
    )
    ok = same and paused and grew and stages[0]["accounts_set_aside"] > 0
    return (
        0
        if ok
        and found["status"] == "done"
        and found["accounts_fully_scanned"] == found["accounts"]
        and not found["accounts_saved_more_than_once"]
        and not found["rows_saved_twice"]
        and not found["accounts_with_wrong_findings"]
        else 1
    )


def large(args) -> int:
    """One account with many resources: whether everything is found, and how long the tool's own work takes.

    The simulator's lists get slower as an account grows, so most of the scan time is the simulator's. With
    `--one-at-a-time`, calls to it run one by one and their time is reported apart.
    """
    mock_random.seed(20270101)
    demo.start_empty()
    began = time.perf_counter()
    expected = simulate.build_large(args.hosts)
    built = time.perf_counter() - began
    calls = simulate.count_calls(args.one_at_a_time)
    spent = {"analyze": 0.0, "save": 0.0}

    def timed(name, real):
        def run(*arguments):
            began = time.perf_counter()
            try:
                return real(*arguments)
            finally:
                spent[name] += time.perf_counter() - began

        return run

    chosen = scanner.Options(regions=["us-east-1"])
    with tempfile.TemporaryDirectory() as folder:
        store = Store(Path(folder))
        scanner.analyze, store.save_account = (
            timed("analyze", scanner.analyze),
            timed("save", store.save_account),
        )
        began = time.perf_counter()
        scan = scanner.run(scanner.new_scan(chosen), chosen, store=store)
        seconds = time.perf_counter() - began
        began = time.perf_counter()
        store.summary(scan.id), store.assets(scan.id, {}), store.finding_groups(scan.id, {})
        first_screen = time.perf_counter() - began
        result = store.export(scan.id)
        megabytes = sum(p.stat().st_size for p in Path(folder).iterdir()) / 1e6
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (
        1024 if sys.platform != "darwin" else 1024 * 1024
    )
    kinds = Counter(a["type"] for a in result["assets"])
    found = {kind: kinds[kind] for kind in expected if kind != "open to the internet"}
    found["open to the internet"] = sum(
        f["title"] == "Instance is open to the internet" for f in result["findings"]
    )
    report = {
        "status": result["status"],
        "account_result": result["accounts"][0]["result"],
        "hosts": args.hosts,
        "assets": len(result["assets"]),
        "findings": len(result["findings"]),
        "expected": expected,
        "found": found,
        "rows_saved_twice": twice(result),
        "seconds_to_build_the_account": round(built),
        "seconds_to_scan": round(seconds, 1),
        "aws_calls": calls["calls"],
        "seconds_to_analyze": round(spent["analyze"], 2),
        "seconds_to_save": round(spent["save"], 2),
        "seconds_for_first_screen": round(first_screen, 3),
        "peak_memory_mb": round(peak),
        "database_mb": round(megabytes, 1),
    }
    if args.one_at_a_time:
        report["seconds_inside_the_simulator"] = round(calls["seconds"], 1)
    print(json.dumps(report, indent=2))
    # The account also has what AWS gives every account, such as default groups, so assets can be a few more.
    every = all(found[kind] >= wanted for kind, wanted in expected.items())
    exact = found["open to the internet"] == expected["open to the internet"]
    return 0 if every and exact and report["status"] == "done" and not report["rows_saved_twice"] else 1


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
    parser.add_argument("check", choices=("scale", "recovery", "expiry", "same", "large"))
    parser.add_argument(
        "--accounts", type=int, default=25, help="member accounts, besides the management account"
    )
    parser.add_argument("--at-once", type=int, default=scanner.ACCOUNTS_AT_ONCE)
    parser.add_argument("--hosts", type=int, default=400, help="large: instances in the one account")
    parser.add_argument(
        "--one-at-a-time", action="store_true", help="large: time the calls to the simulator apart"
    )
    parser.add_argument(
        "--die-after",
        type=int,
        default=0,
        help="recovery and expiry: interrupt the scan each time this many more accounts are saved; "
        "default is a quarter",
    )
    parser.add_argument("--stop-after", type=int, default=0, help=argparse.SUPPRESS)
    parser.add_argument("--child", default="", help=argparse.SUPPRESS)
    parser.add_argument("--folder", default="", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        return _child(args)
    checks = {"scale": scale, "recovery": recovery, "expiry": expiry, "same": same, "large": large}
    return checks[args.check](args)


if __name__ == "__main__":
    sys.exit(main())
