"""The scan must never read as "no" or "on" when AWS said something else, or nothing at all."""

from types import SimpleNamespace

import boto3
import pytest
from botocore.exceptions import ClientError, ConnectTimeoutError, EndpointConnectionError
from botocore.stub import Stubber

from aws_enum import collect_regional as regional
from aws_enum import demo, policy, scanner, store
from aws_enum.analyze import analyze
from aws_enum.context import Context
from aws_enum.model import Account, Check, Scan

US = "111111111111"
REGION = "us-east-1"


def refused(*_, **__):
    raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "Anything")


def context(client=None, **answers):
    """A context whose AWS client gives fixed answers."""
    scan = Scan("test", {})
    scan.accounts = [Account(US, regions=[REGION])]
    ctx = Context(scan, boto3.Session(), US, REGION, "aws", REGION, {US})
    calls = {k: v if callable(v) else (lambda _v=v, **_: _v) for k, v in answers.items()}
    fake = client or SimpleNamespace(can_paginate=lambda operation: False, **calls)
    if client or answers:
        ctx.client = lambda service, region=None: fake
    return ctx


def check(ctx, source):
    return next(c for c in ctx.scan.checks if c.source == source)


def titles(ctx):
    return {f.title: f for f in ctx.scan.findings}


# 1. Every inbound rule is kept


def group(ctx, *permissions, id_="sg-1"):
    answer = {
        "SecurityGroups": [{"GroupId": id_, "GroupName": "web", "OwnerId": US, "IpPermissions": permissions}]
    }
    ctx.client = lambda service, region=None: SimpleNamespace(
        can_paginate=lambda operation: False, describe_security_groups=lambda: answer
    )
    regional.security_groups(ctx)
    return next(a for a in ctx.scan.assets.values() if a.id == id_)


def tcp(port, **sources):
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, **sources}


def interface(ctx, ips=("192.0.2.1",), groups=("sg-1",), **details):
    return ctx.asset(
        "ec2",
        "network interface",
        "eni-1",
        name=details.pop("name", ""),
        details={"public_ips": list(ips), "security_groups": list(groups), **details},
    )


def test_every_inbound_rule_is_kept_with_its_source_and_description():
    found = group(
        context(),
        tcp(
            22,
            IpRanges=[{"CidrIp": "203.0.113.4/32", "Description": "office"}],
            Ipv6Ranges=[{"CidrIpv6": "2001:db8::/32"}],
            PrefixListIds=[{"PrefixListId": "pl-1"}],
            UserIdGroupPairs=[
                {"GroupId": "sg-2", "UserId": US},
                {"GroupId": "sg-3", "UserId": "222222222222"},
            ],
        ),
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    ).details["inbound_rules"]
    assert [r["source"] for r in found] == [
        "203.0.113.4/32",
        "2001:db8::/32",
        "pl-1",
        "sg-2",
        "sg-3",
        "10.0.0.0/8",
    ]
    assert found[0] == {
        "protocol": "tcp",
        "from": 22,
        "to": 22,
        "source": "203.0.113.4/32",
        "account": None,
        "description": "office",
    }
    assert [r["account"] for r in found[3:5]] == [None, "222222222222"]


def test_a_group_without_rules_says_so():
    assert group(context()).details["inbound_rules"] == []


WIDE = "Network interface is open to a very wide range of addresses"


@pytest.mark.parametrize(
    ("permissions", "reported"),
    [
        ([tcp(3389, IpRanges=[{"CidrIp": "52.0.0.0/8"}])], True),
        # Another port open to everyone must not hide it, but the same port makes it pointless.
        (
            [tcp(3389, IpRanges=[{"CidrIp": "52.0.0.0/8"}]), tcp(443, IpRanges=[{"CidrIp": "0.0.0.0/0"}])],
            True,
        ),
        ([tcp(3389, IpRanges=[{"CidrIp": "52.0.0.0/8"}, {"CidrIp": "0.0.0.0/0"}])], False),
        ([tcp(3389, IpRanges=[{"CidrIp": "10.0.0.0/8"}, {"CidrIp": "203.0.113.0/24"}])], False),
    ],
)
def test_very_wide_sources_are_reported(permissions, reported):
    ctx = context()
    group(ctx, *permissions)
    interface(ctx)
    analyze(ctx.scan, US)
    assert (WIDE in titles(ctx)) is reported


EVERYONE = {"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}


def udp(port, **sources):
    return {**tcp(port, **sources), "IpProtocol": "udp"}


def host(ctx, *permissions):
    ctx.fact("used_vpcs", set())
    group(ctx, *permissions)
    found = ctx.asset("ec2", "instance", "i-1", state="running", details={"metadata_v2_required": True})
    interface(ctx, attached_to="i-1")
    analyze(ctx.scan, US)
    return found


def test_a_large_part_of_the_internet_is_not_called_anywhere():
    ctx = context()
    assert host(ctx, tcp(22, IpRanges=[{"CidrIp": "8.0.0.0/7"}])).public is True
    assert set(titles(ctx)) == {"Instance is open to a very wide range of addresses"}
    finding = titles(ctx)["Instance is open to a very wide range of addresses"]
    assert finding.severity == "high" and "8.0.0.0/7" in finding.detail


def test_two_halves_of_the_internet_are_anywhere():
    ctx = context()
    halves = tcp(22, IpRanges=[{"CidrIp": "0.0.0.0/1"}]), tcp(22, IpRanges=[{"CidrIp": "128.0.0.0/1"}])
    assert host(ctx, *halves).public is True
    assert set(titles(ctx)) == {"Instance is open to the internet"}


def test_halves_on_different_ports_are_not_added_up():
    ctx = context()
    host(ctx, tcp(22, IpRanges=[{"CidrIp": "0.0.0.0/1"}]), tcp(80, IpRanges=[{"CidrIp": "128.0.0.0/1"}]))
    assert set(titles(ctx)) == {"Instance is open to a very wide range of addresses"}


@pytest.mark.parametrize(
    ("rule", "public"),
    [
        (udp(5432, **EVERYONE), False),
        (tcp(5432, **EVERYONE), True),
        ({"IpProtocol": "-1", **EVERYONE}, True),
    ],
)
def test_a_database_is_opened_by_tcp_only(rule, public):
    ctx = context()
    group(ctx, rule)
    details = {"ports": [5432], "publicly_accessible": True, "security_groups": ["sg-1"]}
    database = ctx.asset("rds", "database", "db", details=details)
    analyze(ctx.scan, US)
    assert database.public is public
    assert ("Database is open to the internet" in titles(ctx)) is public


@pytest.mark.parametrize(
    ("protocol", "rule", "reachable"),
    [
        ("UDP", udp, "UDP 53"),
        ("UDP", tcp, None),
        ("TCP", tcp, "53"),
        ("TLS", udp, None),
        ("TCP_UDP", udp, "UDP 53"),
        ("TCP_UDP", tcp, "53"),
    ],
)
def test_a_listener_is_opened_by_its_own_protocol(protocol, rule, reachable):
    balancer = {
        "LoadBalancerArn": "arn:lb",
        "LoadBalancerName": "lb",
        "Scheme": "internet-facing",
        "SecurityGroups": ["sg-1"],
    }
    ctx = context(
        describe_load_balancers={"LoadBalancers": [balancer]},
        describe_listeners={"Listeners": [{"Port": 53, "Protocol": protocol}]},
    )
    regional.load_balancers(ctx)
    group(ctx, rule(53, **EVERYONE))
    analyze(ctx.scan, US)
    found = ctx.scan.assets["arn:lb"]
    assert found.public is bool(reachable)
    assert found.details.get("reachable_ports") == reachable


# 2. Logs that do not arrive


def trail(ctx_answers=None, **status):
    ctx = context(
        describe_trails={
            "trailList": [{"TrailARN": f"arn:aws:cloudtrail:{REGION}:{US}:trail/t", "Name": "t"}]
        },
        get_trail_status={"IsLogging": True, **status},
        get_event_selectors=ctx_answers or {},
    )
    regional.cloudtrail(ctx)
    analyze(ctx.scan, US)
    return ctx


def test_healthy_trail_is_on():
    assert check(trail(), "CloudTrail").status == "on"


def test_trail_whose_events_cannot_be_read_is_unknown():
    ctx = trail(refused)
    found = check(ctx, "CloudTrail")
    assert found.status == "unknown" and "could not read which events" in found.note
    assert not [t for t in titles(ctx) if "CloudTrail" in t]


@pytest.mark.parametrize("field", ["LatestDeliveryError", "LatestCloudWatchLogsDeliveryError"])
def test_trail_that_cannot_deliver_is_partly_on(field):
    ctx = trail(**{field: "AccessDenied"})
    found = check(ctx, "CloudTrail")
    assert found.status == "partial" and "AccessDenied" in found.note
    assert titles(ctx)["CloudTrail logs are failing to arrive"].severity == "high"


@pytest.mark.parametrize(
    ("recorder", "channel", "expected"),
    [
        ("Success", "Success", "on"),
        ("FAILURE", "Success", "partial"),
        ("Success", "Failure", "partial"),
        ("Pending", "Not_Applicable", "on"),
    ],
)
def test_config_errors_are_partly_on(recorder, channel, expected):
    ctx = context(
        describe_configuration_recorders={
            "ConfigurationRecorders": [{"recordingGroup": {"allSupported": True}}]
        },
        describe_configuration_recorder_status={
            "ConfigurationRecordersStatus": [{"recording": True, "lastStatus": recorder}]
        },
        describe_delivery_channel_status={
            "DeliveryChannelsStatus": [{"configHistoryDeliveryInfo": {"lastStatus": channel}}]
        },
    )
    regional.config(ctx)
    assert check(ctx, "Config").status == expected


@pytest.mark.parametrize(
    ("logs", "expected", "title"),
    [
        ([{}], "on", None),
        ([{"TrafficType": "ACCEPT"}, {"TrafficType": "REJECT"}], "on", None),
        ([{"TrafficType": "REJECT"}], "partial", "VPC flow logs cover only some traffic"),
        (
            [{"DeliverLogsStatus": "FAILED", "DeliverLogsErrorMessage": "Access error"}],
            "partial",
            "VPC flow logs are failing to arrive",
        ),
        ([{"FlowLogStatus": "INACTIVE"}], "off", "VPC flow logs are missing"),
    ],
)
def test_flow_logs(logs, expected, title):
    ctx = context(
        describe_flow_logs={
            "FlowLogs": [{"ResourceId": "vpc-1", "FlowLogStatus": "ACTIVE", **f} for f in logs]
        }
    )
    regional.flow_logs(ctx)
    ctx.fact("used_vpcs", {"vpc-1"})
    analyze(ctx.scan, US)
    assert check(ctx, "VPC flow logs").status == expected
    assert {t for t in titles(ctx) if "flow logs" in t} == ({title} if title else set())


# 3. Accounts that could not be opened


def test_an_account_that_could_not_be_opened_counts_as_unknown(accounts, monkeypatch):
    original = scanner._assume
    monkeypatch.setattr(
        scanner,
        "_assume",
        lambda s, a, *rest: refused() if a == accounts["production"] else original(s, a, *rest),
    )
    options = scanner.Options(organization=True, role=demo.ROLE, regions=["us-east-1"])
    result = scanner.run(scanner.new_scan(options), options).to_dict()
    found = [c for c in result["checks"] if c["account"] == accounts["production"]]
    assert {c["source"] for c in found} == set(scanner.ALL_SOURCES)
    assert {(c["region"], c["status"]) for c in found} == {("us-east-1", "unknown")}


def test_checks_that_ran_are_not_counted_twice():
    ctx = context()
    ctx.check("CloudTrail", "on")
    scanner._add_unchecked(ctx.scan, ctx.scan.accounts, scanner.Options())
    assert [c.status for c in ctx.scan.checks if c.source == "CloudTrail"] == ["on"]
    assert len(ctx.scan.checks) == len(scanner.ALL_SOURCES)


# 4. "Could not tell" is not "no"


def test_unreadable_group_makes_exposure_unknown():
    ctx = context()
    ctx.fact("used_vpcs", set())
    host = ctx.asset("ec2", "instance", "i-1", state="running")
    card = interface(ctx, groups=["sg-unread"], attached_to="i-1")
    analyze(ctx.scan, US)
    assert (host.public, card.public) == (None, None)


def test_open_group_wins_over_an_unreadable_one():
    ctx = context()
    ctx.fact("used_vpcs", set())
    group(ctx, tcp(22, IpRanges=[{"CidrIp": "0.0.0.0/0"}]))
    host = ctx.asset("ec2", "instance", "i-1", state="running")
    interface(ctx, groups=["sg-unread", "sg-1"], attached_to="i-1")
    analyze(ctx.scan, US)
    assert host.public is True


def test_private_host_with_an_unreadable_group_is_not_unknown():
    ctx = context()
    ctx.fact("used_vpcs", set())
    host = ctx.asset("ec2", "instance", "i-1", state="running")
    interface(ctx, ips=[], groups=["sg-unread"], attached_to="i-1")
    analyze(ctx.scan, US)
    assert host.public is False


def test_host_is_unknown_when_its_network_interfaces_were_not_read():
    ctx = context()
    host = ctx.asset("ec2", "instance", "i-1", state="running")
    analyze(ctx.scan, US)
    assert host.public is None


def test_unreadable_listeners_make_a_load_balancer_unknown():
    balancer = {"LoadBalancerArn": "arn:lb", "LoadBalancerName": "lb", "Scheme": "internet-facing"}
    ctx = context(describe_load_balancers={"LoadBalancers": [balancer]}, describe_listeners=refused)
    regional.load_balancers(ctx)
    analyze(ctx.scan, US)
    assert ctx.scan.assets["arn:lb"].public is None


def test_database_interface_is_reported_when_databases_could_not_be_listed():
    ctx = context()
    group(ctx, tcp(5432, IpRanges=[{"CidrIp": "0.0.0.0/0"}]))
    interface(ctx, name="RDSNetworkInterface")
    analyze(ctx.scan, US)
    assert "Network interface is open to the internet" in titles(ctx)


def test_unreadable_policy_is_unknown_and_exported_as_such():
    ctx = context()
    asset = ctx.asset("sqs", "queue", "q")
    ctx.check_policy(asset, None, known=False)
    assert asset.public is None
    assert "unknown" in store.to_csv(ctx.scan.to_dict()["assets"]).splitlines()[1]


# 5. Lambda aliases and policies that only look restricted


def test_public_address_on_a_lambda_alias_is_found():
    arn = f"arn:aws:lambda:{REGION}:{US}:function:f"
    everyone = '{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunctionUrl"}]}'

    def get_policy(FunctionName, Qualifier=None):
        if Qualifier == "live":
            return {"Policy": everyone}
        raise ClientError({"Error": {"Code": "ResourceNotFoundException", "Message": ""}}, "GetPolicy")

    url = {"FunctionUrl": "https://example", "AuthType": "NONE", "FunctionArn": f"{arn}:live"}
    ctx = context(
        list_functions={"Functions": [{"FunctionName": "f", "FunctionArn": arn}]},
        list_function_url_configs={"FunctionUrlConfigs": [url]},
        get_policy=get_policy,
    )
    regional.functions(ctx)
    assert ctx.scan.assets[arn].public is True
    assert not ctx.scan.gaps


@pytest.mark.parametrize(
    ("condition", "public"),
    [
        ({"ForAllValues:StringEquals": {"aws:PrincipalOrgID": "o-abc"}}, True),
        ({"ForAnyValue:StringLike": {"aws:PrincipalOrgPaths": "o-abc/*"}}, False),
        ({"StringLike": {"aws:PrincipalOrgID": "o-*"}}, True),
        ({"ArnLike": {"aws:SourceArn": "arn:aws:s3:::*"}}, True),
        ({"ArnLike": {"aws:SourceArn": "arn:aws:s3:::my-bucket"}}, False),
        ({"ArnLike": {"aws:SourceArn": "arn:aws:*"}}, True),
        ({"ArnLike": {"aws:SourceArn": f"arn:aws:sns:*:{US}:*"}}, False),
        ({"StringLike": {"aws:SourceArn": f"*:{US}:*"}}, False),
        ({"StringLike": {"aws:userid": "AROAEXAMPLE:*"}}, False),
        ({"StringEquals": {"aws:SourceAccount": [US, "*"]}}, True),
    ],
)
def test_policies_that_only_look_restricted(condition, public):
    statement = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Condition": condition}
    assert bool(policy.public_statements({"Statement": [statement]})) is public


# 6. Mistyped regions


def test_mistyped_region_is_refused_with_a_suggestion():
    with pytest.raises(scanner.ScanError, match="us-esat-1.*Did you mean us-east-1"):
        scanner.new_scan(scanner.Options(regions=["us-esat-1"]))


def test_region_of_another_partition_fails_the_scan(accounts):
    options = scanner.Options(regions=["us-gov-west-1"])
    scan = scanner.run(scanner.new_scan(options), options)
    assert scan.status == "failed" and "us-gov-west-1" in scan.message


@pytest.mark.parametrize(
    ("error", "gaps"),
    [(EndpointConnectionError, 0), (ConnectTimeoutError, 1)],
)
def test_only_a_missing_address_means_the_service_is_not_offered(error, gaps):
    def collector(ctx):
        raise error(endpoint_url="https://example")

    collector.service = "guardduty"
    ctx = context()
    ctx.call_region = "xx-nowhere-1"
    scanner._collect((ctx, "GuardDuty", collector))
    assert check(ctx, "GuardDuty").status == ("unknown" if gaps else "n/a")
    assert len(ctx.scan.gaps) == gaps


# 7. Partial coverage has its own wording


def test_trail_with_some_events_is_not_called_off():
    ctx = trail({"EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}]})
    assert check(ctx, "CloudTrail").status == "partial"
    assert set(titles(ctx)) == {"CloudTrail records only some activity"}


def test_off_and_partial_are_separate_findings():
    ctx = context()
    for region, status in (("us-east-1", "off"), ("eu-west-1", "partial")):
        ctx.scan.add(Check(US, region, "Host access", status, "1 of 2"))
    ctx.scan.accounts[0].regions = []
    analyze(ctx.scan, US)
    assert len(titles(ctx)) == 2


@pytest.mark.parametrize(
    ("kind", "expected"), [("ACCOUNT", "on"), ("ORGANIZATION", "on"), ("ACCOUNT_UNUSED_ACCESS", "off")]
)
def test_only_analyzers_that_look_outside_count(kind, expected):
    ctx = context(list_analyzers={"analyzers": [{"name": "a", "status": "ACTIVE", "type": kind}]})
    regional.access_analyzer(ctx)
    assert check(ctx, "Access Analyzer").status == expected


# 8. Whole lists


def test_queues_are_read_past_the_first_page():
    client = boto3.client("sqs", region_name=REGION)
    with Stubber(client) as stub:
        first = {"QueueUrls": ["https://sqs/1/a"], "NextToken": "more"}
        stub.add_response("list_queues", first, {"MaxResults": 1000})
        stub.add_response(
            "list_queues", {"QueueUrls": ["https://sqs/1/b"]}, {"MaxResults": 1000, "NextToken": "more"}
        )
        for name in "ab":
            expected = {"QueueUrl": f"https://sqs/1/{name}", "AttributeNames": ["Policy"]}
            stub.add_response("get_queue_attributes", {}, expected)
        ctx = context(client=client)
        regional.queues(ctx)
        # The pages come first or interleaved, so count what arrived.
        assert {a.name for a in ctx.scan.assets.values()} == {"a", "b"}


def test_certificates_of_every_kind_are_asked_for():
    client = boto3.client("acm", region_name=REGION)
    asked = []

    def listed(ctx, operation, key, **wanted):
        asked.append(wanted)
        return []

    ctx = context(client=client)
    ctx.pages = lambda *args, **wanted: listed(ctx, *args[1:], **wanted)
    regional.certificates(ctx)
    assert {"RSA_2048", "RSA_4096", "EC_prime256v1"} <= set(asked[0]["Includes"]["keyTypes"])
    assert "ACME" in asked[0]["CertificateKeyPairOrigins"]
    assert asked[1]["RootHierarchyTypes"]


def test_old_metadata_is_reported_only_where_it_matters():
    ctx = context()
    hosts = {
        "quiet": {"instance_profile": "arn:aws:iam::1:instance-profile/app", "metadata_v2_required": False},
        "no-role": {"metadata_v2_required": False},
        "strict": {"instance_profile": "arn:aws:iam::1:instance-profile/app", "metadata_v2_required": True},
    }
    for name, details in hosts.items():
        ctx.asset("ec2", "instance", name, state="running", details=details)
    ctx.fact("used_vpcs", set())
    analyze(ctx.scan, US)
    found = {f.asset_name for f in ctx.scan.findings if f.title == "Instance allows old metadata requests"}
    assert found == {"quiet"}


def test_only_storage_that_aws_calls_unencrypted_is_reported():
    ctx = context()
    ctx.asset("rds", "database", "member", details={"encrypted": False, "cluster": "aurora"})
    ctx.asset("rds", "database cluster", "aurora", details={"encrypted": False})
    ctx.asset("rds", "database", "unsaid", details={})
    ctx.asset("ec2", "volume", "vol-1", details={"encrypted": True})
    analyze(ctx.scan, US)
    assert [(f.title, f.asset_name, f.severity) for f in ctx.scan.findings if "encrypted" in f.title] == [
        ("Database cluster is not encrypted", "aurora", "medium")
    ]


# 9. Deleted instances


@pytest.mark.parametrize(
    ("ec2_read", "answer", "state", "said"),
    [
        (True, {"Reservations": []}, "deleted", "Deleted."),
        (
            True,
            {"Reservations": [{"Instances": [{"InstanceId": "i-9", "State": {"Name": "terminated"}}]}]},
            "terminated",
            "Deleted.",
        ),
        (
            True,
            {"Reservations": [{"Instances": [{"InstanceId": "i-9", "State": {"Name": "running"}}]}]},
            "running",
            "Started while the scan was running",
        ),
        (True, refused, "", "may have been deleted"),
        (False, {"Reservations": []}, "", "may have been deleted"),
    ],
)
def test_an_instance_that_only_has_tags(ec2_read, answer, state, said):
    arn = f"arn:aws:ec2:{REGION}:{US}:instance/i-9"
    tags = [{"Key": "Name", "Value": "old"}]
    ctx = context(
        get_resources={"ResourceTagMappingList": [{"ResourceARN": arn, "Tags": tags}]},
        describe_instances=answer,
    )
    if ec2_read:
        ctx.fact("instances_read", True)
    regional.tagged_resources(ctx)
    found = ctx.scan.assets[arn]
    assert (found.state, found.name) == (state, "old") and said in found.details["source"]
    gone = state in ("deleted", "terminated")
    assert ctx.scan.progress()["counts"]["assets"] == (0 if gone else 1)
    assert len(ctx.scan.to_dict()["assets"]) == 1  # it can still be looked up
