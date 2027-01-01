import boto3
import pytest
from botocore.exceptions import ClientError

from aws_enum import context, demo, scanner
from aws_enum.collect_regional import SOURCES


def found(result, title, account=None):
    return {
        f["asset_name"] for f in result["findings"] if f["title"] == title and account in (None, f["account"])
    }


def status(result, account, region, source):
    return next(
        c["status"]
        for c in result["checks"]
        if (c["account"], c["region"], c["source"]) == (account, region, source)
    )


def test_covers_every_account(result, accounts):
    assert result["status"] == "done"
    assert {a["id"]: a["status"] for a in result["accounts"]} == dict.fromkeys(accounts.values(), "done")
    assert {a["account"] for a in result["assets"]} == set(accounts.values())


def test_only_simulator_limits_are_gaps(result):
    # Anything else here is a collector that broke.
    allowed = {"Access Analyzer", "Systems Manager hosts", "Lambda function URLs"}
    assert {g["what"] for g in result["gaps"]} <= allowed


def test_inventory(result):
    names = {(a["type"], a["name"]) for a in result["assets"]}
    assert {
        ("instance", "billing-worker"),
        ("bucket", "example-prod-invoices"),
        ("database", "billing"),
        ("table", "orders"),
        ("secret", "billing/database"),
        ("function", "webhook"),
        ("user", "alex"),
        ("dns record", "www.example.com"),
        ("queue", "jobs"),
    } <= names


def test_tags_reach_assets_whose_list_call_omits_them(result):
    assert next(a for a in result["assets"] if a["name"] == "jobs")["tags"] == {"Owner": "data-team"}


def test_exposure(result):
    assert found(result, "Instance is open to the internet") == {"bastion-01", "test-desktop", "web-01"}
    assert found(result, "S3 bucket is public") == {"example-prod-website", "example-prod-invoices"}
    assert found(result, "Function policy is open to everyone") == {"webhook"}
    assert found(result, "Unused security group is open to the internet") == {"old-database"}
    assert found(result, "Role trusts an outside account") == {"vendor-monitoring"}
    assert found(result, "Administrator signs in without MFA") == {"alex"}
    assert len(found(result, "EBS snapshot is public")) == 1
    public = {a["name"] for a in result["assets"] if a["public"] and a["type"] in ("instance", "database")}
    assert public == {"bastion-01", "web-01", "test-desktop"}


def test_visibility(result, accounts):
    management, production = accounts["management"], accounts["production"]
    assert status(result, management, "eu-west-1", "CloudTrail") == "on"  # recorded by a trail in us-east-1
    assert status(result, management, "us-east-1", "GuardDuty") == "on"
    assert status(result, production, "us-east-1", "CloudTrail") == "off"
    assert status(result, production, "us-east-1", "VPC flow logs") == "off"
    assert status(result, production, "eu-west-1", "VPC flow logs") == "n/a"
    assert status(result, production, "us-east-1", "Host access") == "unknown"


def test_secret_values_are_not_kept(result):
    assert "do-not-show-this" not in str(result)
    function = next(a for a in result["assets"] if a["name"] == "webhook")
    assert function["details"]["environment_variable_names"] == ["API_TOKEN"]


def test_refused_calls_are_unknown_and_never_off(accounts, monkeypatch):
    def refuse(self, service, region=None):
        raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "Anything")

    monkeypatch.setattr(context.Context, "client", refuse)
    options = scanner.Options(regions=["us-east-1"])
    result = scanner.run(scanner.new_scan(options), options).to_dict()
    assert result["status"] == "done"
    assert {c["status"] for c in result["checks"]} == {"unknown"}
    assert {c["source"] for c in result["checks"]} == {*SOURCES, "VPC flow logs", "Host access"}
    assert {g["reason"] for g in result["gaps"]} == {"denied"}
    assert not result["findings"]


def test_account_that_refuses_the_role_is_reported_and_others_continue(accounts, monkeypatch):
    original = scanner._assume

    def assume(session, account, *rest):
        if account == accounts["production"]:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")
        return original(session, account, *rest)

    monkeypatch.setattr(scanner, "_assume", assume)
    monkeypatch.setattr(scanner, "GLOBAL", {})
    monkeypatch.setattr(scanner, "REGIONAL", {})
    options = scanner.Options(organization=True, role=demo.ROLE, regions=["us-east-1"])
    result = scanner.run(scanner.new_scan(options), options).to_dict()
    states = {a["id"]: a["status"] for a in result["accounts"]}
    assert states[accounts["production"]] == "failed"
    assert states[accounts["development"]] == "done"
    assert ("Whole account", "denied") in {(g["what"], g["reason"]) for g in result["gaps"]}


def test_options_are_checked():
    for options in (
        scanner.Options(organization=True),
        scanner.Options(role="bad role!"),
        scanner.Options(regions=["../x"]),
    ):
        with pytest.raises(scanner.ScanError):
            options.validate()


def test_unknown_profile_is_explained(accounts):
    with pytest.raises(scanner.ScanError, match="no AWS profile"):
        scanner.open_session("does-not-exist")
    assert boto3.Session().region_name == "us-east-1"
