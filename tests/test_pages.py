"""The page asks for a summary or one page of rows, never the whole scan. These must agree with the whole scan."""

import json
import time
from collections import Counter

import pytest

from aws_enum import server
from aws_enum.model import Account, Asset, Check, Finding, Gap, Scan, category
from aws_enum.store import Store, unread


@pytest.fixture(scope="module")
def store(result, tmp_path_factory):
    store = Store(tmp_path_factory.mktemp("pages"))
    store.save(result)
    return store


@pytest.fixture(scope="module")
def client(store):
    client = server.create_app(store, key="k").test_client()
    client.get("/?key=k")
    return client


def get(client, result, what, **params):
    response = client.get(f"/api/scans/{result['id']}/{what}", query_string=params)
    assert response.status_code == 200, response.text
    return response.json


def live(result, account=None):
    return [
        a
        for a in result["assets"]
        if not (a["type"] == "instance" and a["state"] in ("terminated", "deleted"))
        and account in (None, a["account"])
    ]


def test_opening_a_scan_sends_no_rows(client, result):
    opened = client.get(f"/api/scans/{result['id']}").json
    assert not {"assets", "findings", "checks", "gaps"} & set(opened)
    assert opened["counts"]["assets"] == len(live(result))
    assert opened["regions"] == sorted({a["region"] for a in result["assets"]})
    assert opened["types"] == sorted({a["type"] for a in result["assets"]})
    assert opened["integrity"]["discovered"] == 3
    assert client.get(f"/api/scans/{result['id']}/export.json").json == result


def test_summary_counts_match_the_whole_scan(client, result, accounts):
    for account in (None, accounts["production"]):
        found = get(client, result, "summary", account=account or "")
        assets = live(result, account)
        findings = [f for f in result["findings"] if account in (None, f["account"])]
        assert found["by"] == ("region" if account else "account")
        assert found["assets"]["total"] == len(assets)
        assert found["assets"]["public"] == sum(a["public"] is True for a in assets)
        assert found["assets"]["by_category"] == dict(
            Counter(category(a["service"], a["type"]) for a in assets)
        )
        assert dict(found["assets"]["by_type"]) == dict(Counter(a["type"] for a in assets))
        assert dict(found["assets"]["by_place"]) == dict(Counter(a[found["by"]] for a in assets))
        assert found["findings"]["by_severity"] == dict(Counter(f["severity"] for f in findings))
        assert found["findings"]["total"] == len(findings)
        assert found["gaps"] == sum(account in (None, g["account"]) for g in result["gaps"])
        checks = Counter(
            (c["source"], c["status"]) for c in result["checks"] if account in (None, c["account"])
        )
        counted = {
            (s, status): n for s, by in found["checks"]["by_source"].items() for status, n in by.items()
        }
        assert counted == dict(checks)
        in_matrix = sum(
            n for place in found["checks"]["matrix"].values() for by in place.values() for n in by.values()
        )
        assert in_matrix == sum(checks.values())


def test_asset_pages_cover_every_asset_once(client, result):
    seen, offset = [], 0
    while True:
        page = get(client, result, "assets", offset=offset, limit=7)
        seen += [a["key"] for a in page["rows"]]
        offset += 7
        if offset >= page["total"]:
            break
    assert sorted(seen) == sorted(a["key"] for a in live(result))
    assert len(set(seen)) == len(seen)


def test_asset_filters_and_search(client, result, accounts):
    production = accounts["production"]
    found = get(client, result, "assets", account=production, type="instance", public="yes")
    assert {a["name"] for a in found["rows"]} == {"bastion-01", "web-01"}
    assert {a["name"] for a in get(client, result, "assets", category="Databases")["rows"]} == {
        "billing",
        "orders",
    }
    assert {a["name"] for a in get(client, result, "assets", text="BASTION-01 t3.medium")["rows"]} == {
        "bastion-01"
    }
    assert get(client, result, "assets", text="platform-team")["total"] >= 3  # a tag value
    assert get(client, result, "assets", text="100%_no' OR 1=1 --")["total"] == 0
    assert get(client, result, "assets", text="%")["total"] == sum(
        "%" in json.dumps(a) for a in result["assets"]
    )


def test_asset_rows_carry_only_their_addresses(client, result):
    web = next(a for a in result["assets"] if a["name"] == "web-01")
    row = next(a for a in get(client, result, "assets", text="web-01")["rows"] if a["key"] == web["key"])
    wanted = ("private_ips", "public_ips", "elastic_ips")
    assert row["details"] == {k: web["details"][k] for k in wanted}


def test_one_asset_comes_with_its_findings_and_security_groups(client, result):
    bastion = next(a for a in result["assets"] if a["name"] == "bastion-01")
    found = get(client, result, "asset", key=bastion["key"])
    assert {k: v for k, v in found["asset"].items() if k != "reach"} == bastion
    assert {f["title"] for f in found["findings"]} == {
        f["title"] for f in result["findings"] if f["asset"] == bastion["key"]
    }
    group = found["groups"][found["group_ids"][0]]
    assert group["name"] == "bastion" and group["details"]["inbound_rules"][0]["source"] == "0.0.0.0/0"
    assert client.get(f"/api/scans/{result['id']}/asset?key=nothing").status_code == 404


def test_finding_groups_and_their_rows(client, result):
    found = get(client, result, "finding-groups", areas="exposure,identity")
    wanted = [f for f in result["findings"] if f["category"] in ("exposure", "identity")]
    assert found["total"] == len(wanted)
    assert Counter({(g["severity"], g["title"]): g["count"] for g in found["groups"]}) == Counter(
        (f["severity"], f["title"]) for f in wanted
    )
    order = ["critical", "high", "medium", "low"]
    assert [g["severity"] for g in found["groups"]] == sorted(
        (g["severity"] for g in found["groups"]), key=order.index
    )
    rows = get(
        client, result, "findings", areas="exposure,identity", title="S3 bucket is public", severity="high"
    )
    assert {f["asset_name"] for f in rows["rows"]} == {"example-prod-website", "example-prod-invoices"}
    # Each line names one of its assets and counts the rest, so the analyst need not open it to see what it is about.
    buckets = next(g for g in found["groups"] if g["title"] == "S3 bucket is public")
    assert buckets["assets"] == 2 and buckets["asset_name"] == "example-prod-invoices"
    whole = [g for g in found["groups"] if not any(f["asset"] for f in wanted if f["title"] == g["title"])]
    assert all(g["assets"] == 0 and g["asset_name"] is None for g in whole)
    urgent = get(client, result, "finding-groups", severity="urgent", areas="exposure,identity,visibility")
    assert {g["severity"] for g in urgent["groups"]} == {"critical", "high"}


def test_places_and_gaps_pages(client, result):
    places = get(client, result, "places", limit=500)
    assert places["total"] == len({(c["account"], c["region"]) for c in result["checks"]})
    assert sum(len(p["checks"]) for p in places["rows"]) == len(
        {(c["account"], c["region"], c["source"]) for c in result["checks"]}
    )
    first = get(client, result, "places", limit=2)["rows"]
    assert [(p["account"], p["region"]) for p in first] == sorted(
        (p["account"], p["region"]) for p in places["rows"]
    )[:2]
    gaps = get(client, result, "gaps", limit=500)
    assert gaps["total"] == len(result["gaps"]) == len(gaps["rows"])
    searched = get(client, result, "gaps", text="no such words anywhere")
    assert searched["total"] == 0 and searched["without_search"] == len(result["gaps"])


def test_evidence_for_a_cell_of_the_readiness_matrix(client, result, accounts):
    found = get(client, result, "evidence", source="CloudTrail", account=accounts["production"])
    assert {c["status"] for c in found["checks"]} == {"off"}
    assert found["findings"] and found["named"] is None
    assert {r["region"] for r in found["regions"]} == {"us-east-1", "eu-west-1"}
    flow = get(
        client, result, "evidence", source="VPC flow logs", account=accounts["production"], region="us-east-1"
    )
    assert flow["named"] and all(a["type"] in ("vpc", "subnet", "network interface") for a in flow["named"])


def test_bad_paging_is_refused(client, result):
    assert client.get(f"/api/scans/{result['id']}/assets?offset=x").status_code == 400
    assert len(get(client, result, "assets", limit=100000)["rows"]) <= 500
    assert client.get("/api/scans/20270101-000000-abcdef/summary").status_code == 404


def test_policy_blocks_and_simulator_limits_do_not_make_an_account_partial():
    def gap(what, reason, message):
        return Gap("1", "us-east-1", what, reason, message)

    assert unread(gap("EC2 instances", "denied", "AccessDenied: not authorized"))
    assert unread(gap("S3 buckets", "unreachable", "timed out"))
    assert not unread(gap("Resource Explorer", "not set up", ""))
    assert not unread(
        gap("GuardDuty", "denied", "AccessDenied: with an explicit deny in a service control policy")
    )
    assert not unread(gap("Regions that are closed to this account", "denied", "Most calls are denied"))
    assert not unread(gap("Access Analyzer", "error", "404: Not yet implemented"))


@pytest.mark.parametrize("accounts_wanted, assets_each", [(1000, 500)])
def test_a_very_large_scan_opens_quickly(tmp_path, accounts_wanted, assets_each):
    """Half a million assets in a thousand accounts: the first screen must come back in well under three seconds."""
    store = Store(tmp_path)
    scan = Scan("20270101-000000-abcdef", {}, store)
    scan.accounts = [
        Account(f"{n:012}", f"account-{n}", status="done", result="complete") for n in range(accounts_wanted)
    ]
    scan.status = "done"
    store.update(scan)
    types = [("ec2", "instance"), ("ec2", "subnet"), ("s3", "bucket"), ("iam", "role"), ("rds", "database")]
    for number, account in enumerate(scan.accounts):
        part = scan.part(account)
        for i in range(assets_each):
            service, kind = types[i % len(types)]
            part.add_asset(
                Asset(
                    account.id,
                    ("us-east-1", "eu-west-1")[i % 2],
                    service,
                    kind,
                    f"{kind[:3]}-{number}-{i}",
                    name=f"{kind}-{i}",
                    state="running",
                    public=i % 50 == 0,
                    tags={"Owner": f"team-{i % 9}"},
                )
            )
        for i in range(20):
            part.add(
                Finding(
                    ("critical", "high", "medium", "low")[i % 4],
                    "exposure",
                    f"Finding {i % 6}",
                    "detail",
                    "fix",
                    account.id,
                    "us-east-1",
                    f"x-{i}",
                    f"x-{i}",
                )
            )
        for region in ("us-east-1", "eu-west-1"):
            for source in ("CloudTrail", "GuardDuty", "Config"):
                part.add(Check(account.id, region, source, ("on", "off")[number % 2]))
        store.save_account(scan, account, part)
    client = server.create_app(store, key="k").test_client()
    client.get("/?key=k")

    def timed(path):
        began = time.perf_counter()
        response = client.get(f"/api/scans/{scan.id}{path}")
        assert response.status_code == 200
        return time.perf_counter() - began, response.json

    opening = [
        timed(""),
        timed("/summary"),
        timed("/assets?limit=200"),
        timed("/finding-groups?areas=exposure,identity"),
        timed("/places?limit=200"),
        timed("/gaps"),
    ]
    seconds = sum(t for t, _ in opening)
    print(
        f"{accounts_wanted * assets_each:,} assets: first screens in {seconds:.2f}s; each {[round(t, 2) for t, _ in opening]}"
    )
    assert opening[1][1]["assets"]["total"] == accounts_wanted * assets_each
    assert seconds < 3
    search, found = timed("/assets?text=team-3+bucket&account=000000000007")
    assert found["total"] > 0 and search < 3
    everywhere, found = timed("/assets?text=ins-999-0")
    print(f"search in one account {search:.2f}s, in every account {everywhere:.2f}s")
    assert found["total"] >= 1 and everywhere < 3


def test_asset_rows_carry_their_worst_finding(client, result):
    rows = get(client, result, "assets", text="bastion-01")["rows"]
    bastion = next(r for r in rows if r["name"] == "bastion-01")
    own = [f for f in result["findings"] if f["asset"] == bastion["key"]]
    assert bastion["flags"]["count"] == len(own) > 0
    assert bastion["flags"]["worst"] == own[0]["severity"]  # findings come worst first
    quiet = get(client, result, "assets", text="billing-worker")["rows"]
    assert all("flags" not in r for r in quiet if r["name"] == "billing-worker")


def test_internet_facing_tells_no_from_not_checked(client, result):
    rows = {r["name"]: r for r in get(client, result, "assets", limit=500)["rows"]}
    assert rows["example-prod-website"]["reach"] == "yes"
    assert {r["reach"] for r in rows.values() if r["public"] is None} <= {"unknown"}
    checked = [r for r in rows.values() if r["public"] is False and r["type"] == "instance"]
    assert checked and {r["reach"] for r in checked} == {"no"}
    # A security group or an IAM user is never worked out, so it must not read as "No".
    unchecked = [r for r in rows.values() if r["type"] in ("security group", "user")]
    assert unchecked and {r["reach"] for r in unchecked} == {"not checked"}
    one = get(client, result, "asset", key=checked[0]["key"])["asset"]
    assert one["reach"] == "no"


def test_assets_that_words_name(store, result):
    role = next(a for a in result["assets"] if a["type"] == "role")
    bucket = next(a for a in result["assets"] if a["type"] == "bucket")
    words = [role["arn"].upper(), bucket["name"], "no-such-asset", ""]
    assert {a["key"] for a in store.named(result["id"], words)} == {role["key"], bucket["key"]}
    assert store.named(result["id"], []) == []
    assert store.named("20200101-000000-abcdef", words) == []
