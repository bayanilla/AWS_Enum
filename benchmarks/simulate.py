"""A simulated organization of any size, for benchmarks and scale tests.

Each member account gets one of a few fixed sets of resources, so the right answer for every account is known
before the scan runs. The AWS side is moto, in memory. Nothing here touches a real account.
"""

from __future__ import annotations

import threading
import time
from contextlib import nullcontext

import boto3
import botocore.client
from botocore.credentials import RefreshableCredentials
from botocore.exceptions import ClientError

from aws_enum import demo

REGIONS = ["us-east-1", "eu-west-1"]

# What each kind of account must produce: (finding title, asset name) pairs.
EXPECTED = {
    "exposed": {
        ("Instance is open to the internet", "bastion"),
        ("S3 bucket is public", "{account}-public"),
        ("Unused security group is open to the internet", "old-database"),
    },
    "identity": {
        ("Administrator signs in without MFA", "alex"),
        ("Role trusts an outside account", "vendor-monitoring"),
    },
    "quiet": set(),
}
KINDS = list(EXPECTED)


def build(members: int) -> dict[str, str]:
    """Start the simulation with `members` member accounts. Returns each account ID and its kind."""
    organizations = boto3.client("organizations")
    organizations.create_organization(FeatureSet="ALL")
    kinds = {boto3.client("sts").get_caller_identity()["Account"]: "management"}
    for number in range(members):
        kind = KINDS[number % len(KINDS)]
        created = organizations.create_account(
            Email=f"a{number}@example.com", AccountName=f"{kind}-{number:04}"
        )
        account = created["CreateAccountStatus"]["AccountId"]
        kinds[account] = kind
        _SEED[kind](demo._inside(account), account)
    return kinds


def _exposed(session, account: str) -> None:
    vpc, subnet = demo._network(session, "us-east-1", "main")
    group = demo._group(session, "us-east-1", vpc, "bastion", [22])
    demo._host(session, "us-east-1", subnet, group, "bastion", True, "required")
    inside = demo._group(session, "us-east-1", vpc, "internal", [5432], "10.20.0.0/16")
    demo._host(session, "us-east-1", subnet, inside, "worker", False, "required")
    demo._group(session, "us-east-1", vpc, "old-database", [3306])
    s3 = session.client("s3")
    s3.create_bucket(Bucket=f"{account}-public")
    s3.put_bucket_acl(Bucket=f"{account}-public", ACL="public-read")
    s3.create_bucket(Bucket=f"{account}-private")


def _identity(session, account: str) -> None:
    iam = session.client("iam")
    iam.create_role(
        RoleName="vendor-monitoring",
        AssumeRolePolicyDocument=demo._trust({"AWS": f"arn:aws:iam::{demo.OUTSIDE_ACCOUNT}:root"}),
    )
    iam.create_user(UserName="alex")
    iam.create_login_profile(UserName="alex", Password="Example-password-1")
    iam.attach_user_policy(UserName="alex", PolicyArn=demo._admin_policy(iam))
    session.client("sqs", "eu-west-1").create_queue(QueueName="jobs", tags={"Owner": "data-team"})


def _quiet(session, account: str) -> None:
    session.client("dynamodb").create_table(
        TableName="orders",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )


_SEED = {"exposed": _exposed, "identity": _identity, "quiet": _quiet}


def build_large(hosts: int) -> dict[str, int]:
    """One account with many resources, and no organization. Returns how many of each the scan must find.

    Every host has a security group of its own, a network interface and a volume. One host in ten is open to
    the internet on port 22. A quarter as many unused groups, buckets and roles are added.
    """
    session = boto3.Session(region_name="us-east-1")
    ec2 = session.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.20.64.0/18")["Subnet"]["SubnetId"]
    gateway = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    table = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)
    for number in range(hosts):
        open_ = number % 10 == 0
        group = demo._group(
            session,
            "us-east-1",
            vpc,
            f"app-{number}",
            [22] if open_ else [443],
            "0.0.0.0/0" if open_ else "10.20.0.0/16",
        )
        demo._host(session, "us-east-1", subnet, group, f"host-{number}", open_, "required")
    others = hosts // 4
    s3, iam = session.client("s3"), session.client("iam")
    for number in range(others):
        ec2.create_security_group(GroupName=f"unused-{number}", Description="unused", VpcId=vpc)
        s3.create_bucket(Bucket=f"bucket-{number}-of-{others}")
        iam.create_role(
            RoleName=f"role-{number}", AssumeRolePolicyDocument=demo._trust({"Service": "ec2.amazonaws.com"})
        )
    return {
        "instance": hosts,
        "security group": hosts + others,
        "network interface": hosts,
        "volume": hosts,
        "bucket": others,
        "role": others,
        "open to the internet": -(-hosts // 10),
    }


def count_calls(one_at_a_time: bool = False) -> dict:
    """Count AWS calls. With one call at a time, also the time spent in them, which is the simulator's own."""
    real = botocore.client.BaseClient._make_api_call
    found = {"calls": 0, "seconds": 0.0}
    lock, turn = threading.Lock(), threading.Lock() if one_at_a_time else nullcontext()

    def call(self, operation, arguments):
        with turn:
            began = time.perf_counter()
            try:
                return real(self, operation, arguments)
            finally:
                with lock:
                    found["calls"] += 1
                    found["seconds"] += time.perf_counter() - began

    botocore.client.BaseClient._make_api_call = call
    return found


def refuse(accounts: set[str]) -> None:
    """Make these accounts refuse the role, as an account does where the role was never created."""
    real = botocore.client.BaseClient._make_api_call

    def call(self, operation, arguments):
        if operation == "AssumeRole" and arguments["RoleArn"].split(":")[4] in accounts:
            message = f"User is not authorized to perform: sts:AssumeRole on resource: {arguments['RoleArn']}"
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": message}}, operation)
        return real(self, operation, arguments)

    botocore.client.BaseClient._make_api_call = call


def expire() -> dict:
    """Let the test make AWS answer that credentials have run out. Returns the switch: set "what" to "all" for
    every call, to "sign-in" for the calls made with the sign-in itself, or to "" for none.

    With "sign-in", an account that already has a session of the role is still answered, as it is for up to an
    hour after a single sign-on session ends.
    """
    real = botocore.client.BaseClient._make_api_call
    switch = {"what": ""}

    def call(self, operation, arguments):
        of_role = isinstance(self._request_signer._credentials, RefreshableCredentials)
        if switch["what"] == "all" or (switch["what"] == "sign-in" and not of_role):
            message = "The security token included in the request is expired"
            raise ClientError({"Error": {"Code": "ExpiredToken", "Message": message}}, operation)
        return real(self, operation, arguments)

    botocore.client.BaseClient._make_api_call = call
    return switch


def slow_down(seconds: float) -> None:
    """Make every AWS call wait, as a real one waits for the network. moto answers at once otherwise."""
    real = botocore.client.BaseClient._make_api_call

    def call(self, operation, arguments):
        time.sleep(seconds)
        return real(self, operation, arguments)

    botocore.client.BaseClient._make_api_call = call


def wrong_accounts(result: dict, kinds: dict[str, str]) -> list[str]:
    """Accounts whose findings differ from what their kind must produce. Empty means the scan was accurate."""
    watched = {title for pairs in EXPECTED.values() for title, _ in pairs}
    found: dict[str, set] = {account: set() for account in kinds}
    for finding in result["findings"]:
        if finding["title"] in watched:
            found.setdefault(finding["account"], set()).add((finding["title"], finding["asset_name"]))
    wrong = []
    for account, kind in kinds.items():
        expected = {(title, name.format(account=account)) for title, name in EXPECTED.get(kind, set())}
        if found[account] != expected:
            wrong.append(account)
    return wrong


def fingerprint(result: dict) -> dict[str, list]:
    """Everything a scan found, in an order that does not depend on how the scan was run."""

    def rows(kind: str) -> list:
        return sorted(tuple(sorted((k, repr(v)) for k, v in row.items())) for row in result[kind])

    return {kind: rows(kind) for kind in ("assets", "findings", "checks", "gaps")}
