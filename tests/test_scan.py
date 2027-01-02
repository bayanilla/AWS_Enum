from datetime import datetime, timedelta, timezone

import boto3
import botocore.client
import pytest
from botocore.exceptions import ClientError

from aws_enum import collect_global, context, demo, scanner
from aws_enum.analyze import _untagged_gap
from aws_enum.collect_global import _unused
from aws_enum.collect_regional import SOURCES, _unlisted, explored_resources
from aws_enum.model import Account, Scan, category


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
    allowed = {"Access Analyzer", "Systems Manager hosts", "Lambda function URLs", "Resource Explorer"}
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
    assert found(result, "Instance is kept off the internet by its network path only") == {"report-runner"}
    assert found(result, "S3 bucket is public") == {"example-prod-website", "example-prod-invoices"}
    assert found(result, "Function policy is open to everyone") == {"webhook"}
    assert found(result, "Unused security group is open to the internet") == {"old-database"}
    assert found(result, "Role trusts an outside account") == {"vendor-monitoring"}
    assert found(result, "Administrator signs in without MFA") == {"alex"}
    assert len(found(result, "EBS snapshot is public")) == 1
    assert found(result, "User has full administrator access") == {"alex"}
    assert found(result, "Custom policy allows every action on every resource") == {"full-access"}
    assert found(result, "EBS volume is not encrypted")  # the simulator does not encrypt root disks either
    assert len(found(result, "EBS snapshot is not encrypted")) == 1
    assert not found(result, "Database is not encrypted")  # billing is encrypted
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


class FakeExplorer:
    """Stands in for Resource Explorer, which moto does not simulate."""

    def __init__(self, state=None, view=""):
        self.state, self.view, self.calls = state, view, []

    def get_index(self):
        self.calls.append("get_index")
        if not self.state:
            raise ClientError({"Error": {"Code": "ResourceNotFoundException", "Message": "none"}}, "GetIndex")
        return {"State": self.state}

    def get_default_view(self):
        self.calls.append("get_default_view")
        return {"ViewArn": self.view} if self.view else {}

    def get_paginator(self, operation):
        self.calls.append(operation)
        return self

    def paginate(self, ViewArn, PaginationConfig):
        assert ViewArn == self.view
        assert PaginationConfig["PageSize"] < 1000

        def item(arn, account="111111111111", region="us-east-1"):
            return {"Arn": arn, "OwningAccountId": account, "Region": region}

        return [
            {
                "Resources": [
                    item("arn:aws:kinesis:us-east-1:111111111111:stream/clicks"),
                    item("arn:aws:sqs:us-east-1:111111111111:known"),
                    item("arn:aws:kinesis:eu-west-1:111111111111:stream/elsewhere", region="eu-west-1"),
                    item("arn:aws:kinesis:us-east-1:222222222222:stream/other", account="222222222222"),
                ]
            }
        ]


def explore(monkeypatch, explorer):
    scan = Scan("test", {})
    scan.accounts = [Account("111111111111", regions=["us-east-1"])]
    ctx = context.Context(scan, None, "111111111111", "us-east-1", "aws", "us-east-1", {"111111111111"})
    monkeypatch.setattr(ctx, "client", lambda service, region=None: explorer)
    ctx.asset("sqs", "queue", "known", arn="arn:aws:sqs:us-east-1:111111111111:known")
    explored_resources(ctx)
    _untagged_gap(scan, "111111111111")
    return scan


def test_resource_explorer_adds_what_nothing_else_listed(monkeypatch):
    scan = explore(monkeypatch, FakeExplorer("ACTIVE", "arn:view"))
    assert {a.name for a in scan.assets.values()} == {"known", "clicks"}
    assert not scan.gaps


@pytest.mark.parametrize(
    "explorer", [FakeExplorer(), FakeExplorer("CREATING", "arn:view"), FakeExplorer("ACTIVE")]
)
def test_resource_explorer_is_never_set_up_by_a_scan(monkeypatch, explorer):
    scan = explore(monkeypatch, explorer)
    assert "list_resources" not in explorer.calls  # this call would create an index
    assert [g.reason for g in scan.gaps.values()] == ["not set up"]


def test_unused_needs_age_and_no_recent_use():
    now = datetime.now(timezone.utc)
    old, recent = now - timedelta(days=200), now - timedelta(days=5)
    assert _unused(old, None)
    assert _unused(old, old)
    assert not _unused(old, recent)
    assert not _unused(recent, None)


def test_unused_identities_are_reported(accounts, monkeypatch):
    monkeypatch.setattr(collect_global, "UNUSED_DAYS", -1)  # the simulated identities are new
    monkeypatch.setattr(scanner, "REGIONAL", {})
    options = scanner.Options(organization=True, role=demo.ROLE, regions=["us-east-1"])
    result = scanner.run(scanner.new_scan(options), options).to_dict()
    assert found(result, "Access key has not been used in -1 days") == {"deploy-bot"}
    assert found(result, "Console password has not been used in -1 days") == {"alex"}
    assert {"vendor-monitoring", "ci-deploy"} <= found(result, "Role has not been used in -1 days")


@pytest.mark.parametrize(
    ("key", "caller", "expected"),
    [
        ("ASIAEXAMPLE", "arn:aws:sts::111111111111:assumed-role/audit/me", []),
        ("AKIAEXAMPLE", "arn:aws:iam::111111111111:user/me", ["long-lived"]),
        ("AKIAEXAMPLE", "arn:aws:iam::111111111111:root", ["root user", "long-lived"]),
    ],
)
def test_credential_warnings(key, caller, expected):
    warnings = scanner.credential_warnings(boto3.Session(key, "secret"), caller)
    assert len(warnings) == len(expected)
    assert all(word in warning for word, warning in zip(expected, warnings, strict=True))


def test_scanning_from_the_management_account_is_noted(result):
    assert any("management account" in n for n in result["notices"])


@pytest.mark.parametrize("named", [True, False])
@pytest.mark.parametrize("refused", [("DescribeInstances",), ("ec2",)])
def test_a_region_that_refuses_only_ec2_is_not_closed(accounts, monkeypatch, named, refused):
    original = botocore.client.BaseClient._make_api_call

    def limited(self, operation, parameters):
        names = {operation, self.meta.service_model.service_name}
        if self.meta.region_name != "eu-west-1" or not names & set(refused) or operation == "DescribeRegions":
            return original(self, operation, parameters)
        message = "You are not authorized" + (" by a service control policy" if named else "")
        raise ClientError({"Error": {"Code": "UnauthorizedOperation", "Message": message}}, operation)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", limited)
    options = scanner.Options(regions=["us-east-1", "eu-west-1"])
    result = scanner.run(scanner.new_scan(options), options).to_dict()
    account = result["accounts"][0]
    assert account["regions"] == ["eu-west-1", "us-east-1"] and not account["blocked"]
    assert ("EC2 instances", "eu-west-1") in {(g["what"], g["region"]) for g in result["gaps"]}
    assert status(result, account["id"], "eu-west-1", "Host access") == "unknown"
    assert status(result, account["id"], "eu-west-1", "CloudTrail") == "on"


@pytest.mark.parametrize("named", [True, False])
def test_an_account_limited_to_its_home_region_is_reported_once(accounts, monkeypatch, named):
    """Newer AWS accounts refuse nearly everything outside a home region, which is often not us-east-1."""
    original = botocore.client.BaseClient._make_api_call

    def limited(self, operation, parameters):
        service, region = self.meta.service_model.service_name, self.meta.region_name
        everywhere = ("iam", "sts", "organizations", "route53", "cloudfront")
        plan_allows = service not in ("guardduty", "securityhub", "accessanalyzer")
        # The policy that AWS uses leaves a few services out in us-east-1.
        left_out = region == "us-east-1" and service in ("acm", "logs")
        if (region == "us-east-2" and plan_allows) or service in everywhere or left_out:
            return original(self, operation, parameters)
        message = "You are not authorized"
        if named:  # AWS does not name the policy for every service
            message += ", with an explicit deny in a service control policy: arn:example"
        raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": message}}, operation)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", limited)
    options = scanner.Options()
    result = scanner.run(scanner.new_scan(options), options).to_dict()

    account = result["accounts"][0]
    assert result["status"] == "done"
    assert account["regions"] == ["us-east-2"]
    assert "us-east-1" in account["blocked"] and len(account["blocked"]) > 10
    assert not [g for g in result["gaps"] if g["reason"] == "denied" and g["region"] in account["blocked"]]
    summary = [g for g in result["gaps"] if g["what"] == "Regions that are closed to this account"]
    assert len(summary) == 1 and summary[0]["count"] > 100
    assert ("may be on your sign-in only" in summary[0]["message"]) is not named
    assert {c["region"] for c in result["checks"]} == {"us-east-2"}
    for source in ("GuardDuty", "Security Hub", "Access Analyzer"):
        assert status(result, account["id"], "us-east-2", source) == ("blocked" if named else "unknown")
    assert len(result["gaps"]) < 15
    assert any(a["type"] == "bucket" for a in result["assets"])  # S3 was asked through the open region


def test_instance_addresses(result):
    web = next(a for a in result["assets"] if a["name"] == "web-01")["details"]
    eip = next(a for a in result["assets"] if a["type"] == "elastic ip")["details"]
    assert len(web["private_ips"]) == 2  # primary first, then the secondary the demo adds
    assert web["private_ips"] == web["network_interfaces"][0]["private_ips"]
    assert web["public_ips"] == web["elastic_ips"] == [eip["public_ip"]]
    assert eip["attached_to"] == next(a for a in result["assets"] if a["name"] == "web-01")["id"]


def test_the_management_account_is_known_when_the_account_list_is_refused(accounts, monkeypatch):
    """A member account can see which account manages it, but usually not list the others."""
    original = botocore.client.BaseClient._make_api_call
    management, own = "999999999999", "111111111111"

    def member(self, operation, parameters):
        if operation == "DescribeOrganization":
            return {"Organization": {"Id": "o-example", "MasterAccountId": management}}
        if operation == "ListAccounts":
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, operation)
        return original(self, operation, parameters)

    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", member)
    scan = Scan("test", {})
    members, known = scanner._organization(scan, boto3.Session(), own, "us-east-1", required=False)
    assert (members, known) == ([], {management})
    assert [g.what.startswith("Organization account list") for g in scan.gaps.values()] == [True]


@pytest.mark.parametrize(
    ("path", "name", "ours"),
    [
        ("/managed/", "AWSManagedExampleRole", True),
        ("/aws-reserved/sso.amazonaws.com/", "AWSReservedSSO_Example", True),
        ("/managed/", "deploy", False),
        ("/", "AWSManagedExampleRole", False),
    ],
)
def test_roles_that_aws_manages_are_not_offered_for_removal(path, name, ours):
    assert collect_global._managed_by_aws({"Path": path, "RoleName": name}) is ours


@pytest.mark.parametrize(
    ("service", "type_", "expected"),
    [
        ("memorydb", "parametergroup", "Everything else"),
        ("memorydb", "acl", "Everything else"),
        ("rds", "cluster pg", "Everything else"),
        ("memorydb", "cluster", "Databases"),
        ("rds", "database", "Databases"),
        ("iam", "user", "Identity"),
    ],
)
def test_database_settings_are_not_databases(service, type_, expected):
    assert category(service, type_) == expected


def list_by_tag(*arns, facts=()):
    """What is added for resources that only the tag service lists, next to an instance that EC2 listed."""
    scan = Scan("test", {})
    ctx = context.Context(scan, None, "111111111111", "us-east-1", "aws", "us-east-1", {"111111111111"})
    for fact in facts:
        ctx.fact(fact, True)
    ctx.asset("ec2", "instance", "i-1", arn=ctx.arn("ec2", "instance/i-1"))
    record = _unlisted(ctx)
    return [a and (a.service, a.type, a.id) for a in (record(arn, {}, "test") for arn in arns)]


def test_an_instance_that_systems_manager_also_lists_appears_once():
    ssm = "arn:aws:ssm:us-east-1:111111111111:managed-instance/"
    assert list_by_tag(f"{ssm}i-1", f"{ssm}i-2", f"{ssm}mi-3") == [
        None,
        ("ec2", "instance", "i-2"),
        ("ssm", "managed instance", "mi-3"),
    ]


def test_groups_and_rules_that_ec2_did_not_list_are_left_out_only_when_it_was_read():
    ec2 = "arn:aws:ec2:us-east-1:111111111111:"
    arns = (f"{ec2}security-group/sg-1", f"{ec2}security-group-rule/sgr-1")
    assert list_by_tag(*arns, facts=["security_groups_read"]) == [None, None]
    assert list_by_tag(*arns) == [
        ("ec2", "security group", "sg-1"),
        ("ec2", "security group rule", "sgr-1"),
    ]
