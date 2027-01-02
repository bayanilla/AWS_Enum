"""Each account is kept apart and saved as it finishes, so an interrupted scan loses nothing and can carry on."""

import json
import stat
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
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

    # Another process opens the store and finds the scan that nobody is running any more.
    monkeypatch.setattr("aws_enum.store._alive", lambda pid: False)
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
    assert scan.status == "failed" and "started from account" in scan.message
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


def test_one_account_with_expired_credentials_does_not_pause_the_scan(accounts, tmp_path, monkeypatch):
    def run_out(part):
        raise expired_token()

    stop_at(monkeypatch, accounts["production"], run_out)
    store = Store(tmp_path)
    scan = scanner.run(scanner.new_scan(options()), options(), store=store)
    assert scan.status == "done"  # the sign-in itself still works
    states = {a.id: (a.status, a.result) for a in scan.accounts}
    assert states[accounts["production"]] == ("failed", "failed")
    assert states[accounts["development"]] == ("done", "partial")  # the simulator cannot answer everything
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
    listed = client.get("/api/scans").json[0]
    assert listed["status"] == "done" and not listed["resumable"]
    assert client.post(f"/api/scans/{result['id']}/resume", json={}).status_code == 400
    assert same_results(client.get(f"/api/scans/{result['id']}").json, result)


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
    lock, now, most = threading.Lock(), [0], [0]
    real = scanner._collect_now

    def counted(task):
        with lock:
            now[0] += 1
            most[0] = max(most[0], now[0])
        try:
            time.sleep(0.01)
            return real(task)
        finally:
            with lock:
                now[0] -= 1

    monkeypatch.setattr(scanner, "_collect_now", counted)
    under_way = []
    real_one = scanner._scan_one
    monkeypatch.setattr(
        scanner,
        "_scan_one",
        lambda scan, *rest: (
            under_way.append(sum(a.status == "scanning" for a in scan.accounts)) or real_one(scan, *rest)
        ),
    )
    assert scanner.run(scanner.new_scan(limited), limited).status == "done"
    assert most[0] == 4
    assert max(under_way) >= 1  # more than one account was under way at the same time


def test_at_once_settings_are_checked():
    for wrong in ({"accounts_at_once": 0}, {"accounts_at_once": 26}, {"calls_at_once": 3}):
        with pytest.raises(scanner.ScanError):
            scanner.new_scan(scanner.Options(**wrong))
