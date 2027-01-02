import pytest

from aws_enum import addresses, policy
from aws_enum.analyze import describe_rules

OURS = "111111111111"
THEIRS = "222222222222"


def doc(principal, condition=None, effect="Allow"):
    statement = {"Effect": effect, "Principal": principal, "Action": "sts:AssumeRole", "Resource": "*"}
    return {"Statement": [statement | ({"Condition": condition} if condition else {})]}


@pytest.mark.parametrize(
    ("principal", "condition", "public"),
    [
        ("*", None, True),
        ({"AWS": "*"}, None, True),
        ({"AWS": ["*", OURS]}, None, True),
        ({"AWS": OURS}, None, False),
        ({"Service": "sns.amazonaws.com"}, None, False),
        ("*", {"StringEquals": {"AWS:SourceOwner": OURS}}, False),
        ("*", {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}, False),
        ("*", {"ArnLike": {"aws:SourceArn": f"arn:aws:sns:us-east-1:{OURS}:topic"}}, False),
        ("*", {"ArnLike": {"aws:SourceArn": "arn:aws:s3:*:*:*"}}, True),
        ("*", {"StringLike": {"aws:PrincipalOrgID": "*"}}, True),
        ("*", {"StringNotEquals": {"aws:PrincipalOrgID": "o-1"}}, True),
        ("*", {"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-1"}}, True),
        ("*", {"Bool": {"aws:SecureTransport": "true"}}, True),
        ("*", {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}, True),
        ("*", {"IpAddress": {"aws:SourceIp": ["0.0.0.0/1"]}}, True),
        ("*", {"IpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}, False),
    ],
)
def test_public(principal, condition, public):
    assert bool(policy.public_statements(doc(principal, condition))) is public


def test_deny_and_empty_policies_are_not_public():
    assert not policy.public_statements(doc("*", effect="Deny"))
    assert not policy.public_statements(None)
    assert not policy.public_statements("")


def test_not_principal_is_public():
    assert policy.public_statements(
        {"Statement": {"Effect": "Allow", "NotPrincipal": {"AWS": OURS}, "Action": "*"}}
    )


def test_external_accounts():
    principals = {"AWS": [f"arn:aws:iam::{THEIRS}:root", OURS, f"arn:aws:iam::{OURS}:role/x", "AIDAEXAMPLE"]}
    assert policy.external_accounts(doc(principals), {OURS}) == [THEIRS]


@pytest.mark.parametrize(
    ("subject", "unscoped"),
    [(None, True), ("*", True), ("repo:*", True), ("repo:example/app:*", False)],
)
def test_github_trust(subject, unscoped):
    provider = {"Federated": f"arn:aws:iam::{OURS}:oidc-provider/token.actions.githubusercontent.com"}
    condition = {"StringLike": {"token.actions.githubusercontent.com:sub": subject}} if subject else None
    assert policy.unscoped_github_trust(doc(provider, condition)) is unscoped


@pytest.mark.parametrize(
    ("sources", "everyone"),
    [
        (["0.0.0.0/0"], True),
        (["::/0"], True),
        (["2000::/3"], True),
        (["0.0.0.0/1", "128.0.0.0/1"], True),
        (["::/1", "8000::/1"], True),
        # Everything but the reserved ranges, which is a common way to write "the internet".
        (
            [
                "0.0.0.0/5",
                "8.0.0.0/7",
                "11.0.0.0/8",
                "12.0.0.0/6",
                "16.0.0.0/4",
                "32.0.0.0/3",
                "64.0.0.0/2",
                "128.0.0.0/2",
                "192.0.0.0/3",
            ],
            True,
        ),
        (["0.0.0.0/1"], False),
        (["8.0.0.0/7"], False),
        (["0.0.0.0/1", "128.0.0.0/2"], False),
        (["0.0.0.0/1", "::/2"], True),
        (["10.0.0.0/8", "sg-1", "pl-1"], False),
        ([], False),
    ],
)
def test_sources_that_cover_the_internet(sources, everyone):
    assert policy.covers_internet(sources) is everyone


@pytest.mark.parametrize(
    ("cidr", "wide", "huge"),
    [
        ("0.0.0.0/1", True, True),
        ("8.0.0.0/7", True, True),
        ("52.0.0.0/8", True, False),
        ("10.0.0.0/8", False, False),
        ("203.0.113.0/24", False, False),
        ("2001:db8::/32", False, False),
        ("sg-1", False, False),
    ],
)
def test_wide_and_huge_ranges(cidr, wide, huge):
    found = addresses.parse(cidr)
    assert (bool(found) and addresses.is_wide(found), policy.is_huge_cidr(cidr)) == (wide, huge)


def rule(protocol, low=None, high=None):
    return {"protocol": protocol, "from": low, "to": high, "cidr": "0.0.0.0/0"}


@pytest.mark.parametrize(
    ("rules", "severity"),
    [
        ([rule("tcp", 443, 443)], "low"),
        ([rule("tcp", 8080, 8080)], "medium"),
        ([rule("tcp", 443, 443), rule("tcp", 22, 22)], "high"),
        ([rule("tcp", 20, 25)], "high"),
        ([rule("tcp", 0, 65535)], "critical"),
        ([rule("-1")], "critical"),
        ([rule("icmp", -1, -1)], "low"),
    ],
)
def test_port_severity(rules, severity):
    assert describe_rules(rules)[0] == severity
