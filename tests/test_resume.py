"""Each account is kept apart and saved as it finishes, so an interrupted scan loses nothing and can carry on."""

import json
import sqlite3
import stat
import threading
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

import botocore.client
import pytest
from botocore.credentials import RefreshableCredentials
from botocore.exceptions import ClientError

from aws_enum import demo, scanner, server
from aws_enum.model import Account, Asset, Finding, Scan
from aws_enum.store import DATABASE, Store

REGIONS = ["us-east-1", "eu-west-1"]


def options(at_once=1):
    """One account at a time, so that a test can say which accounts were finished when something went wrong."""
    return scanner.Options(organization=True, role=demo.ROLE, regions=list(REGIONS), accounts_at_once=at_once)


def rows(result, kind):
    return sorted(json.dumps(row, sort_keys=True) for row in result[kind])


def same_results(one, other):
    return all(rows(one, kind) == rows(other, kind) for kind in ("assets", "findings", "checks", "gaps"))


def stop_at(monkeypatch, account_id, then):
    """Run `then` when the scan reaches one account, in place of scanning it."""
    real = scanner._scan_account

    def scan_account(part, session, account, place, wanted):
        if account.id == account_id:
            return then(part)
        return real(part, session, account, place, wanted)

    monkeypatch.setattr(scanner, "_scan_account", scan_account)


def test_the_store_gives_back_what_the_scan_found(result, accounts, tmp_path):
    store = Store(tmp_path)
    store.save(result)
    assert store.load(result["id"]) == result
    assert stat.S_IMODE((tmp_path / DATABASE).stat().st_mode) == 0o600
    assert store.describe(result["id"])["counts"]["assets"] == sum(
        not (a["type"] == "instance" and a["state"] == "terminated") for a in result["assets"]
    )


def test_scans_saved_as_files_by_earlier_versions_still_open(result, tmp_path):
    old = {k: v for k, v in result.items() if k != "integrity"}
    old["accounts"] = [
        {k: a[k] for k in ("id", "name", "status", "message", "regions", "blocked")}
        for a in result["accounts"]
    ]
    (tmp_path / f"{old['id']}.json").write_text(json.dumps(old))
    (tmp_path / "20270101-000000-abcdef.json").write_text("not a scan")
    store = Store(tmp_path)
    assert store.ids() == [old["id"]]
    loaded = store.load(old["id"])
    assert same_results(loaded, result)
    assert [a["result"] for a in loaded["accounts"]] == [a["result"] for a in result["accounts"]]
    assert (tmp_path / f"{old['id']}.json").exists()  # the file is left where it was


def test_accounts_of_scans_saved_by_earlier_versions_get_the_result_they_had(tmp_path):
    def account(number, status, message=""):
        return {"id": f"{number:012}", "name": "", "status": status, "message": message, "regions": []}

    denied = "AccessDenied: User is not authorized to perform: sts:AssumeRole"
    old = {
        "id": "20270101-000000-abcdef",
        "status": "cancelled",
        "accounts": [
            account(1, "done"),
            account(2, "done"),
            account(3, "failed", denied),
            account(4, "failed", "Could not connect to the endpoint URL"),
            account(5, "failed", "The account is suspended."),
            account(6, "failed", "Stopped before it finished."),
            account(7, "pending"),
        ],
        "gaps": [
            {
                "account": f"{2:012}",
                "region": "us-east-1",
                "what": "Lambda",
                "reason": "denied",
                "message": "",
            },
            {
                "account": f"{3:012}",
                "region": "global",
                "what": "Whole account",
                "reason": "denied",
                "message": "",
            },
            {"account": f"{4:012}", "region": "global", "what": "Whole account", "reason": "unreachable"},
        ],
    }
    for gap in old["gaps"]:
        gap.setdefault("message", "")
    (tmp_path / f"{old['id']}.json").write_text(json.dumps(old))
    store = Store(tmp_path)
    found = store.describe(store.ids()[0])
    assert [a["result"] for a in found["accounts"]] == [
        "complete",
        "partial",
        "denied",
        "failed",
        "inactive",
        "stopped",
        "",
    ]
    whole = found["integrity"]
    assert (whole["active"], whole["complete"], whole["status"]) == (6, 1, "incomplete")
    assert scanner.resumable(found)  # and it can be carried on, like a scan that this version stopped


def test_accounts_do_not_share_results(accounts):
    scan = Scan("20270101-000000-abcdef", {})
    first, second = Account("111111111111"), Account("222222222222")
    scan.accounts = [first, second]
    one, two = scan.part(first), scan.part(second)
    one.add_asset(Asset("111111111111", "us-east-1", "ec2", "instance", "i-1"))
    one.add(Finding("high", "exposure", "t", "d", "n", "111111111111", "us-east-1"))
    assert not two.assets and not two.findings and not scan.assets
    assert one.accounts == [first] and two.accounts == [second]
    one.expired.set()
    assert one.halted and not two.halted  # one account's expired credentials do not stop another
    scan.cancelled.set()
    assert two.halted


def test_a_stopped_process_keeps_finished_accounts_and_resume_adds_the_rest(
    result, accounts, tmp_path, monkeypatch
):
    class Killed(BaseException):
        """Stands for the process ending: nothing catches it."""

    def die(part):
        raise Killed

    store = Store(tmp_path)
    stop_at(monkeypatch, accounts["development"], die)
    scan = scanner.new_scan(options())
    with pytest.raises(Killed):
        scanner.run(scan, options(), store=store)
    monkeypatch.undo()
    assert Store(tmp_path).describe(scan.id)["status"] == "running"  # the scan's process still holds its lock
    for lock in store._running.values():
        lock.close()  # the system does this when a process ends, however it ends

    # Another process opens the store and finds the scan that nobody is running any more.
    reopened = Store(tmp_path)
    found = reopened.describe(scan.id)
    assert found["status"] == "interrupted"
    assert scanner.resumable(found)
    states = {a["id"]: a["status"] for a in found["accounts"]}
    assert states == {
        accounts["management"]: "done",
        accounts["production"]: "done",
        accounts["development"]: "pending",
    }
    kept = reopened.load(scan.id)
    assert {a["account"] for a in kept["assets"]} == {accounts["management"], accounts["production"]}
    assert found["integrity"]["status"] == "incomplete"

    scanned = []
    real = scanner._scan_account
    monkeypatch.setattr(
        scanner,
        "_scan_account",
        lambda part, session, account, *rest: (
            scanned.append(account.id) or real(part, session, account, *rest)
        ),
    )
    again = scanner.resume(reopened.open_scan(scan.id), scanner.resume_options(found), store=reopened)
    assert again.status == "done"
    assert scanned == [accounts["development"]]  # finished accounts are not scanned again
    final = reopened.load(scan.id)
    assert same_results(final, result)  # nothing lost, and nothing twice
    assert not scanner.resumable(reopened.describe(scan.id))


def test_resuming_twice_adds_nothing(result, accounts, tmp_path):
    store = Store(tmp_path)
    store.save(result)
    described = store.describe(result["id"])
    scan = store.open_scan(result["id"])
    scan.accounts[2].status, scan.accounts[2].result = "failed", "failed"
    scanner.resume(scan, scanner.resume_options(described), store=store)
    assert same_results(store.load(result["id"]), result)


def test_resume_needs_the_account_the_scan_started_from(result, tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.save(result)
    scan = store.open_scan(result["id"])
    scan.accounts[1].status = "failed"
    monkeypatch.setattr(
        scanner,
        "identify",
        lambda session: {"Account": "999999999999", "Arn": "arn:aws:iam::999999999999:root"},
    )
    scanner.resume(scan, scanner.resume_options(store.describe(result["id"])), store=store)
    assert scan.outcome == "failed" and "started from account" in scan.note
    # Carrying on could not begin, so what is saved about the scan is as it was.
    assert store.describe(result["id"])["status"] == "done" and not store.describe(result["id"])["message"]
    assert same_results(store.load(result["id"]), result)


def expired_token():
    return ClientError(
        {"Error": {"Code": "ExpiredToken", "Message": "The security token has expired"}}, "DescribeInstances"
    )


def test_a_sign_in_that_runs_out_pauses_the_scan_and_signing_in_again_finishes_it(
    result, accounts, tmp_path, monkeypatch
):
    store = Store(tmp_path)
    signed_in = {"now": True}
    real_identify = scanner.identify

    def identify(session):
        if not signed_in["now"]:
            raise scanner.ScanError("AWS did not accept these credentials.")
        return real_identify(session)

    def run_out(part):
        signed_in["now"] = False
        part.add_asset(Asset(accounts["production"], "us-east-1", "ec2", "instance", "i-half-read"))
        raise expired_token()

    monkeypatch.setattr(scanner, "identify", identify)
    stop_at(monkeypatch, accounts["production"], run_out)
    scan = scanner.run(scanner.new_scan(options()), options(), store=store)
    assert scan.status == "paused"
    assert "Sign in again" in scan.message and "1 of 3" in scan.message
    paused = store.load(scan.id)
    assert {a["account"] for a in paused["assets"]} == {accounts["management"]}  # nothing half read is kept
    assert not [g for g in paused["gaps"] if "Expired" in g["message"]]  # and it is not reported as a gap
    assert [a["status"] for a in paused["accounts"]] == ["done", "pending", "pending"]
    assert scanner.resumable(store.describe(scan.id))

    monkeypatch.undo()
    scanner.resume(store.open_scan(scan.id), scanner.resume_options(store.describe(scan.id)), store=store)
    assert same_results(store.load(scan.id), result)


def test_a_sign_in_that_runs_out_before_the_next_role_can_be_used_pauses_the_scan(
    result, accounts, tmp_path, monkeypatch
):
    """As when a single sign-on session ends: AWS refuses the sign-in itself, so no other role can be used."""
    store = Store(tmp_path)
    real_call, real_save = botocore.client.BaseClient._make_api_call, store.save_account
    signed_in = {"now": True}

    def call(self, operation, arguments):
        if not signed_in["now"] and not isinstance(self._request_signer._credentials, RefreshableCredentials):
            raise expired_token()
        return real_call(self, operation, arguments)

    def save(scan, account, part):
        real_save(scan, account, part)
        signed_in["now"] = False  # once the first account, the management account, is saved

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", call)
    monkeypatch.setattr(store, "save_account", save)
    scan = scanner.run(scanner.new_scan(options()), options(), store=store)
    assert scan.status == "paused" and "1 of 3" in scan.message
    paused = store.load(scan.id)
    assert [(a["status"], a["result"]) for a in paused["accounts"]] == [
        ("done", "complete"),
        ("pending", ""),
        ("pending", ""),
    ]
    assert not [
        g for g in paused["gaps"] if g["what"] == "Whole account"
    ]  # no account is reported as refused

    monkeypatch.undo()
    scanner.resume(store.open_scan(scan.id), scanner.resume_options(store.describe(scan.id)), store=store)
    assert same_results(store.load(scan.id), result)


def test_one_account_with_expired_credentials_does_not_pause_the_scan(accounts, tmp_path, monkeypatch):
    def run_out(part):
        raise expired_token()

    stop_at(monkeypatch, accounts["production"], run_out)
    store = Store(tmp_path)
    scan = scanner.run(scanner.new_scan(options()), options(), store=store)
    assert scan.status == "done"  # the sign-in itself still works
    states = {a.id: (a.status, a.result) for a in scan.accounts}
    assert states[accounts["production"]] == ("failed", "failed")
    assert states[accounts["development"]] == ("done", "complete")
    assert store.describe(scan.id)["integrity"]["status"] == "incomplete"


def test_a_collector_that_meets_expired_credentials_sets_the_account_aside(accounts):
    scan = Scan("20270101-000000-abcdef", {})
    account = Account(accounts["management"])
    part = scan.part(account)

    def collector(ctx):
        ok, _ = ctx.attempt("Bucket policy", lambda: (_ for _ in ()).throw(expired_token()))
        assert not ok

    collector.service = "s3"
    ctx = scanner.Context(part, None, account.id, "us-east-1", "aws", "us-east-1", {account.id})
    scanner._collect((ctx, "S3 buckets", collector))
    assert part.expired.is_set()


def test_member_account_credentials_renew_themselves(accounts):
    session = scanner.open_session()
    calls = []
    session.events.register("before-call.sts.AssumeRole", lambda **_: calls.append(1))
    place = scanner.Place(accounts["management"], "aws", "us-east-1", set(accounts.values()))
    assumed = scanner._assume(session, accounts["production"], place, options())
    assert len(calls) == 1
    client = assumed.client("sts", region_name="us-east-1")
    assert client.get_caller_identity()["Account"] == accounts["production"]
    assert len(calls) == 1
    # The hour is nearly up, both for the credentials in use and for botocore's own copy of AWS's answer.
    soon = datetime.now(timezone.utc) + timedelta(seconds=30)
    credentials = assumed.get_credentials()
    credentials._expiry_time = soon
    for cached in credentials._refresh_using.__self__._cache.values():
        cached["Credentials"]["Expiration"] = soon.isoformat()
    assert client.get_caller_identity()["Account"] == accounts["production"]
    assert len(calls) == 2
    with pytest.raises(Exception, match="not on the read-only allow-list"):
        assumed.client("ec2", region_name="us-east-1").run_instances(ImageId="ami-1", MinCount=1, MaxCount=1)


def test_no_credentials_reach_the_store(result, tmp_path):
    store = Store(tmp_path)
    chosen = scanner.Options(
        organization=True, role=demo.ROLE, external_id="secret-external-id", regions=["us-east-1"]
    )
    scan = scanner.run(scanner.new_scan(chosen), chosen, store=store)
    assert scan.status == "done"
    assert store.describe(scan.id)["options"]["external_id"] is True  # that one was used, and no more
    on_disk = b"".join(p.read_bytes() for p in tmp_path.iterdir())
    for private in (b"secret-external-id", b"SessionToken", b"SecretAccessKey", b"aws_secret_access_key"):
        assert private not in on_disk


def test_the_page_can_resume_a_scan(result, accounts, tmp_path):
    store = Store(tmp_path)
    store.save(result)
    scan = store.open_scan(result["id"])
    scan.status = "interrupted"
    scan.accounts[2].status, scan.accounts[2].result = "pending", ""
    store.update(scan)
    client = server.create_app(store, key="k").test_client()
    client.get("/?key=k")
    listed = client.get("/api/scans").json[0]
    assert listed["resumable"] and listed["integrity"]["waiting"] == 1
    assert client.post(f"/api/scans/{result['id']}/resume", json={}).status_code == 202
    deadline = time.time() + 60
    while client.get(f"/api/scans/{result['id']}/progress").json["status"] == "running":
        assert time.time() < deadline
        time.sleep(0.1)
    ended = client.get(f"/api/scans/{result['id']}/progress").json
    assert ended["outcome"] == "done" and ended["run"] == {"accounts": 1, "finished": 1, "failed": 0}
    listed = client.get("/api/scans").json[0]
    assert listed["status"] == "done" and not listed["resumable"]
    assert client.post(f"/api/scans/{result['id']}/resume", json={}).status_code == 400
    assert same_results(client.get(f"/api/scans/{result['id']}/export.json").json, result)


def test_accounts_scanned_together_give_the_same_results_as_one_at_a_time(result, accounts):
    together = scanner.Options(organization=True, role=demo.ROLE, regions=list(REGIONS), accounts_at_once=3)
    scan = scanner.run(scanner.new_scan(together), together)
    assert scan.status == "done"
    one_by_one = scanner.Options(organization=True, role=demo.ROLE, regions=list(REGIONS), accounts_at_once=1)
    assert same_results(scan.to_dict(), scanner.run(scanner.new_scan(one_by_one), one_by_one).to_dict())
    assert same_results(scan.to_dict(), result)


def test_calls_at_once_are_limited_across_accounts(accounts, monkeypatch):
    limited = scanner.Options(
        organization=True, role=demo.ROLE, regions=["us-east-1"], accounts_at_once=3, calls_at_once=4
    )
    lock, now, most, under_way = threading.Lock(), [0], [0], []
    real = botocore.client.BaseClient._make_api_call

    def counted(self, operation, arguments):
        # Collectors and their helpers, which are the threads that the limit is for.
        if not threading.current_thread().name.startswith("collect"):
            return real(self, operation, arguments)
        with lock:
            now[0] += 1
            most[0] = max(most[0], now[0])
        try:
            time.sleep(0.002)
            return real(self, operation, arguments)
        finally:
            with lock:
                now[0] -= 1

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", counted)
    real_one = scanner._scan_one

    def one(scan, *rest):
        under_way.append(sum(a.status == "scanning" for a in scan.accounts))
        return real_one(scan, *rest)

    monkeypatch.setattr(scanner, "_scan_one", one)
    scan = scanner.run(scanner.new_scan(limited), limited)
    assert scan.status == "done"
    assert most[0] == 4  # the S3 helpers are within the limit too, and the limit is used in full
    assert max(under_way) >= 1  # more than one account was under way at the same time
    assert {a.result for a in scan.accounts} == {"complete"}


def test_helpers_give_up_the_collectors_place_while_they_work(accounts):
    scan = Scan("20270101-000000-abcdef", {})
    scan.slots = threading.BoundedSemaphore(1)  # one place in all, which the collector itself holds
    part = scan.part(Account(accounts["management"]))
    ctx = scanner.Context(part, None, accounts["management"], "us-east-1", "aws", "us-east-1", set())
    with scan.slots:
        assert ctx.together(lambda n: n * 2, range(20)) == [n * 2 for n in range(20)]  # it does not lock up
        assert not scan.slots.acquire(blocking=False)  # and the collector has its place back


def test_at_once_settings_are_checked():
    for wrong in ({"accounts_at_once": 0}, {"accounts_at_once": 26}, {"calls_at_once": 3}):
        with pytest.raises(scanner.ScanError):
            scanner.new_scan(scanner.Options(**wrong))


def test_command_line_lists_resumes_and_deletes(result, accounts, tmp_path, monkeypatch, capsys):
    from aws_enum import __main__ as cli

    monkeypatch.setattr(cli, "Store", lambda: Store(tmp_path))
    store = Store(tmp_path)
    store.save(result)
    scan = store.open_scan(result["id"])
    scan.status = "interrupted"
    scan.accounts[1].status, scan.accounts[1].result = "pending", ""
    store.update(scan)
    assert cli.main(["list"]) == 0
    assert "(can be resumed)" in capsys.readouterr().out
    out = tmp_path / "out.json"
    assert cli.main(["resume", "--out", str(out)]) == 0
    assert "3 of 3 accounts fully scanned (100.0%). The scan is complete." in capsys.readouterr().err
    assert same_results(json.loads(out.read_text()), result)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert cli.main(["resume"]) == 2  # nothing is left to carry on
    other = Store(tmp_path)  # another copy of AWS Enum takes the scan up again
    scan = other.open_scan(result["id"])
    scan.status = "running"
    assert other.claim(scan.id)
    other.update(scan)
    capsys.readouterr()
    assert cli.main(["delete", result["id"]]) == 2
    assert "still running" in capsys.readouterr().err
    scan.status = "done"
    other.update(scan)
    other.release(scan.id)
    assert cli.main(["delete", result["id"]]) == 0
    assert Store(tmp_path).ids() == []


def test_one_scan_cannot_be_run_by_two_processes(result, tmp_path):
    ours, theirs = Store(tmp_path), Store(tmp_path)  # two copies of AWS Enum with the same folder
    ours.save(result)
    scan = ours.open_scan(result["id"])
    scan.accounts[1].status, scan.accounts[1].result = "pending", ""
    scan.status = "running"
    assert ours.claim(scan.id)
    ours.update(scan)
    assert (
        theirs.ids() and theirs.describe(scan.id)["status"] == "running"
    )  # it is alive, so it is left alone
    second = scanner.resume(
        theirs.open_scan(scan.id), scanner.resume_options(theirs.describe(scan.id)), store=theirs
    )
    assert second.status == "failed" and "already running" in second.message
    assert theirs.describe(scan.id)["status"] == "running"  # and nothing was written over it
    ours.release(scan.id)
    assert theirs.ids() and theirs.describe(scan.id)["status"] == "interrupted"
    assert not list(tmp_path.glob("*.lock"))


def test_partly_scanned_accounts_can_be_scanned_again(result, accounts, tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.save(result)
    scan = store.open_scan(result["id"])
    scan.accounts[2].result = "partial"  # as if its role had lacked a permission
    store.update(scan)
    described = store.describe(result["id"])
    assert not scanner.resumable(described) and scanner.resumable(described, ("partial",))
    scanned = []
    real = scanner._scan_account
    monkeypatch.setattr(
        scanner,
        "_scan_account",
        lambda part, session, account, *rest: (
            scanned.append(account.id) or real(part, session, account, *rest)
        ),
    )
    again = scanner.resume(
        store.open_scan(result["id"]), scanner.resume_options(described), store=store, results=("partial",)
    )
    assert again.status == "done" and scanned == [accounts["development"]]
    assert store.describe(result["id"])["integrity"]["status"] == "complete"
    assert same_results(store.load(result["id"]), result)
    with pytest.raises(scanner.ScanError):
        scanner.resume(
            store.open_scan(result["id"]),
            scanner.resume_options(described),
            store=store,
            results=("complete",),
        )


def test_an_account_that_aws_did_not_answer_for_is_kept_but_scanned_again(accounts, tmp_path, monkeypatch):
    from botocore.exceptions import ConnectTimeoutError

    real = botocore.client.BaseClient._make_api_call
    down = {"now": False}

    def call(self, operation, arguments):
        # The network drops while the production account is being read.
        if down["now"] and threading.current_thread().name.startswith("collect"):
            raise ConnectTimeoutError(endpoint_url="https://ec2.us-east-1.amazonaws.com")
        return real(self, operation, arguments)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", call)
    real_account = scanner._scan_account

    def scan_account(part, session, account, *rest):
        down["now"] = account.id == accounts["production"]
        return real_account(part, session, account, *rest)

    monkeypatch.setattr(scanner, "_scan_account", scan_account)
    store = Store(tmp_path)
    scan = scanner.run(scanner.new_scan(options()), options(), store=store)
    states = {a.id: (a.status, a.result) for a in scan.accounts}
    assert states[accounts["production"]] == ("failed", "failed")  # not "done", so carrying on reads it again
    assert states[accounts["management"]] == states[accounts["development"]] == ("done", "complete")
    assert "no answer" in scan.accounts[1].message
    described = store.describe(scan.id)
    assert described["integrity"]["status"] == "incomplete" and scanner.resumable(described)
    assert any(g["reason"] == "unreachable" for g in store.load(scan.id)["gaps"])  # what was read is kept


def test_the_page_tells_a_scan_it_runs_from_one_that_another_process_runs(result, tmp_path):
    store = Store(tmp_path)
    store.save(result)
    other = Store(tmp_path)
    scan = other.open_scan(result["id"])
    scan.status = "running"
    assert other.claim(scan.id)
    other.update(scan)
    client = server.create_app(store, key="k").test_client()
    client.get("/?key=k")
    listed = client.get("/api/scans").json[0]
    assert listed["status"] == "running" and listed["live"] is False
    assert client.get(f"/api/scans/{scan.id}").json["live"] is False
    assert client.get(f"/api/scans/{scan.id}/progress").status_code == 404
    refused = client.post(f"/api/scans/{scan.id}/resume", json={})
    assert refused.status_code == 400 and "still running" in refused.json["error"]
    other.release(scan.id)


def test_accounts_export_says_how_far_each_account_got(result, accounts, tmp_path):
    store = Store(tmp_path)
    store.save(result)
    client = server.create_app(store, key="k").test_client()
    client.get("/?key=k")
    lines = client.get(f"/api/scans/{result['id']}/accounts.csv").text.splitlines()
    assert lines[0] == "account,name,result,regions_scanned,regions_closed_by_policy,note"
    assert len(lines) == 4 and all(",complete,2,0," in line for line in lines[1:])


# --- Interrupted more than once, and accounts that are scanned again ----------------------------------


class Killed(BaseException):
    """Stands for the process ending: nothing catches it."""


def die(part):
    raise Killed


def end_process(store):
    """What the system does when a process ends, however it ends: it lets go of the scan's lock."""
    for lock in store._running.values():
        lock.close()


def counted_twice(loaded):
    """Log sources that are in the results more than once for the same account and region."""
    places = Counter((c["account"], c["region"], c["source"]) for c in loaded["checks"])
    return sum(n - 1 for n in places.values() if n > 1)


def noted_as_not_scanned(loaded, account):
    return sum(c["account"] == account and "was not scanned" in c["note"] for c in loaded["checks"])


EVERY_SOURCE = len(REGIONS) * len(scanner.ALL_SOURCES)


def stopped_at_production(store, accounts, monkeypatch):
    """A scan that the person stopped when it reached the second of its three accounts."""
    scan = scanner.new_scan(options())
    stop_at(monkeypatch, accounts["production"], lambda part: scan.cancelled.set())
    scanner.run(scan, options(), store=store)
    monkeypatch.undo()
    stopped = store.load(scan.id)
    assert stopped["status"] == "cancelled"
    for name in ("production", "development"):  # in the totals as unknown, and not left out of them
        assert noted_as_not_scanned(stopped, accounts[name]) == EVERY_SOURCE
    return scan.id


def with_a_partly_scanned_account(store, result):
    """A finished scan whose third account gave some answers and not others."""
    store.save(result)
    scan = store.open_scan(result["id"])
    scan.accounts[2].result = "partial"
    store.update(scan)
    return result["id"]


def test_a_scan_stopped_carried_on_and_then_killed_counts_nothing_twice(
    result, accounts, tmp_path, monkeypatch
):
    store = Store(tmp_path)
    scan_id = stopped_at_production(store, accounts, monkeypatch)
    stop_at(monkeypatch, accounts["development"], die)
    with pytest.raises(Killed):
        scanner.resume(store.open_scan(scan_id), scanner.resume_options(store.describe(scan_id)), store=store)
    monkeypatch.undo()
    end_process(store)

    reopened = Store(tmp_path)
    killed = reopened.load(scan_id)
    assert killed["status"] == "interrupted" and scanner.resumable(reopened.describe(scan_id))
    assert counted_twice(killed) == 0
    assert noted_as_not_scanned(killed, accounts["production"]) == 0  # it has answers of its own now
    assert noted_as_not_scanned(killed, accounts["development"]) == EVERY_SOURCE  # still counted as unknown
    final = scanner.resume(
        reopened.open_scan(scan_id), scanner.resume_options(reopened.describe(scan_id)), store=reopened
    )
    assert final.status == "done" and same_results(reopened.load(scan_id), result)


def test_a_scan_stopped_twice_still_counts_the_account_that_was_not_scanned(
    result, accounts, tmp_path, monkeypatch
):
    store = Store(tmp_path)
    scan_id = stopped_at_production(store, accounts, monkeypatch)
    again = store.open_scan(scan_id)
    stop_at(monkeypatch, accounts["development"], lambda part: again.cancelled.set())
    scanner.resume(again, scanner.resume_options(store.describe(scan_id)), store=store)
    monkeypatch.undo()
    stopped = store.load(scan_id)
    assert stopped["status"] == "cancelled" and counted_twice(stopped) == 0
    assert noted_as_not_scanned(stopped, accounts["production"]) == 0
    assert noted_as_not_scanned(stopped, accounts["development"]) == EVERY_SOURCE
    assert again.run == {"accounts": 2, "finished": 2, "failed": 1}
    final = scanner.resume(
        store.open_scan(scan_id), scanner.resume_options(store.describe(scan_id)), store=store
    )
    assert final.status == "done" and same_results(store.load(scan_id), result)


@pytest.mark.parametrize("how", ["denied", "stopped", "no answer"])
def test_a_finished_account_keeps_its_results_when_a_later_scan_of_it_does_not_finish(
    result, accounts, tmp_path, monkeypatch, how
):
    store = Store(tmp_path)
    scan_id = with_a_partly_scanned_account(store, result)
    again = store.open_scan(scan_id)

    def fail(part):
        part.add_asset(Asset(accounts["development"], "us-east-1", "ec2", "instance", "i-half-read"))
        if how == "denied":
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "Not allowed"}}, "AssumeRole")
        if how == "stopped":
            again.cancelled.set()
        else:
            part.unreachable, part.accounts[0].tasks_total = 9, 10

    stop_at(monkeypatch, accounts["development"], fail)
    scanner.resume(again, scanner.resume_options(store.describe(scan_id)), store=store, results=("partial",))
    found = store.describe(scan_id)
    assert found["status"] == "done" and not found["message"]  # no account is left to carry on
    assert again.outcome == ("cancelled" if how == "stopped" else "done")
    account = found["accounts"][2]
    assert (account["status"], account["result"]) == ("done", "partial")
    assert account["message"].startswith(scanner.KEPT)
    assert same_results(store.load(scan_id), result)  # what it had is all there, and nothing half read
    assert again.run == {"accounts": 1, "finished": 1, "failed": 1}
    assert not scanner.resumable(found) and scanner.resumable(found, ("partial",))


def test_a_killed_run_that_was_scanning_accounts_again_leaves_the_scan_finished(
    result, accounts, tmp_path, monkeypatch
):
    store = Store(tmp_path)
    scan_id = with_a_partly_scanned_account(store, result)
    stop_at(monkeypatch, accounts["development"], die)
    with pytest.raises(Killed):
        scanner.resume(
            store.open_scan(scan_id),
            scanner.resume_options(store.describe(scan_id)),
            store=store,
            results=("partial",),
        )
    monkeypatch.undo()
    end_process(store)
    reopened = Store(tmp_path)
    found = reopened.describe(scan_id)
    assert found["status"] == "done" and not found["message"]  # not "interrupted" with nothing to carry on
    assert found["finished"] and found["accounts"][2]["result"] == "partial"
    assert same_results(reopened.load(scan_id), result)
    assert not scanner.resumable(found) and scanner.resumable(found, ("partial",))


def test_a_sign_in_that_runs_out_while_accounts_are_scanned_again_leaves_them_as_they_were(
    result, accounts, tmp_path, monkeypatch
):
    store = Store(tmp_path)
    scan_id = with_a_partly_scanned_account(store, result)
    signed_in = {"now": True}
    real_identify = scanner.identify

    def identify(session):
        if not signed_in["now"]:
            raise scanner.ScanError("AWS did not accept these credentials.")
        return real_identify(session)

    def run_out(part):
        signed_in["now"] = False
        raise expired_token()

    monkeypatch.setattr(scanner, "identify", identify)
    stop_at(monkeypatch, accounts["development"], run_out)
    again = store.open_scan(scan_id)
    scanner.resume(again, scanner.resume_options(store.describe(scan_id)), store=store, results=("partial",))
    assert again.outcome == "paused" and "scan them again" in again.note
    found = store.describe(scan_id)
    assert found["status"] == "done" and not found["message"]
    assert found["accounts"][2]["result"] == "partial" and not found["accounts"][2]["message"]
    assert same_results(store.load(scan_id), result)
    assert again.run == {"accounts": 1, "finished": 0, "failed": 0}


def test_an_account_that_could_not_be_saved_is_left_as_it_was(accounts, tmp_path, monkeypatch):
    store = Store(tmp_path)
    real = store.save_account

    def save(scan, account, part):
        if account.id == accounts["production"]:
            raise sqlite3.OperationalError("database or disk is full")
        return real(scan, account, part)

    monkeypatch.setattr(store, "save_account", save)
    scan = scanner.run(scanner.new_scan(options()), options(), store=store)
    assert scan.status == "failed" and "Unexpected error" in scan.message
    found = store.describe(scan.id)
    states = {a["id"]: a["status"] for a in found["accounts"]}
    assert states[accounts["management"]] == "done"
    assert states[accounts["production"]] == "pending"  # not "done" with nothing saved for it
    assert scanner.resumable(found)
    monkeypatch.undo()
    again = scanner.resume(store.open_scan(scan.id), scanner.resume_options(found), store=store)
    loaded = store.load(scan.id)
    assert again.status == "done" and loaded["integrity"]["status"] == "complete"
    assert counted_twice(loaded) == 0


def test_command_line_says_when_scanning_again_could_not_start(result, tmp_path, monkeypatch, capsys):
    from aws_enum import __main__ as cli

    monkeypatch.setattr(cli, "Store", lambda: Store(tmp_path))
    scan_id = with_a_partly_scanned_account(Store(tmp_path), result)
    monkeypatch.setattr(
        scanner,
        "identify",
        lambda session: {"Account": "999999999999", "Arn": "arn:aws:iam::999999999999:root"},
    )
    assert cli.main(["resume", scan_id, "--again", "partial"]) == 1
    assert "started from account" in capsys.readouterr().err
    found = Store(tmp_path).describe(scan_id)
    assert found["status"] == "done" and not found["message"]  # the saved scan is as it was


def test_the_page_says_when_carrying_on_could_not_start(result, tmp_path, monkeypatch):
    store = Store(tmp_path)
    scan_id = with_a_partly_scanned_account(store, result)
    client = server.create_app(store, key="k").test_client()
    client.get("/?key=k")
    monkeypatch.setattr(
        scanner,
        "_prepare",
        lambda *_: (_ for _ in ()).throw(
            scanner.ScanError("This scan was started from account 1, and so on.")
        ),
    )
    assert client.post(f"/api/scans/{scan_id}/resume", json={"results": ["partial"]}).status_code == 202
    deadline = time.time() + 30
    while (ended := client.get(f"/api/scans/{scan_id}/progress").json)["status"] == "running":
        assert time.time() < deadline
        time.sleep(0.05)
    assert ended["outcome"] == "failed" and "started from account" in ended["note"]
    assert ended["status"] == "done"  # what is saved about the scan is as it was
    listed = client.get("/api/scans").json[0]
    assert listed["status"] == "done" and not listed["message"]
    assert same_results(store.load(scan_id), result)
