"""Reading resource policies: is this open to anyone, or to an account we do not own?"""

from __future__ import annotations

import ipaddress
import json
import re
from functools import lru_cache

# Condition keys that tie a request to a known caller. A "*" principal with one of these is not public.
_RESTRICTING_KEYS = {
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceowner",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:userid",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceip",
    "kms:calleraccount",
    "s3:dataaccesspointaccount",
    "s3:dataaccesspointarn",
}
_POSITIVE_OPERATORS = {
    "stringequals",
    "stringequalsignorecase",
    "stringlike",
    "arnequals",
    "arnlike",
    "ipaddress",
}
_ACCOUNT_IN_ARN = re.compile(r"^arn:[^:]+:(?:iam|sts)::(\d{12}):")


def as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def parse(document) -> dict:
    if not document:
        return {}
    return json.loads(document) if isinstance(document, str) else document


def allow_statements(document) -> list[dict]:
    return [s for s in as_list(parse(document).get("Statement")) if s.get("Effect") == "Allow"]


@lru_cache(maxsize=4096)
def _network(source: str):
    """The address range, or None for a source that is not one, such as a security group."""
    try:
        return ipaddress.ip_network(source, strict=False)
    except ValueError:
        return None


# IPv4 ranges that are never used on the internet. A list of sources may leave them out and still mean everyone.
_NOT_INTERNET = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/3",
    )
]
_INTERNET_V6 = ipaddress.ip_network("2000::/3")


def covers_internet(sources) -> bool:
    """True when the ranges together cover every public IPv4 or every public IPv6 address.

    A rule can say "everyone" with one range or with several, such as 0.0.0.0/1 and 128.0.0.0/1.
    """
    networks = [n for n in map(_network, sources) if n]
    v4 = [n for n in networks if n.version == 4]
    if any(n.prefixlen == 0 for n in networks):
        return True
    # Reserved ranges alone leave most of the internet out, so this cannot be true by accident.
    if v4 and next(ipaddress.collapse_addresses(v4 + _NOT_INTERNET)).prefixlen == 0:
        return True
    v6 = ipaddress.collapse_addresses([n for n in networks if n.version == 6])
    return any(_INTERNET_V6.subnet_of(n) for n in v6)


def is_huge_cidr(cidr: str) -> bool:
    """True for ranges that hold a large part of the internet, or all of it.

    AWS also treats a policy as public when its source range is wider than an IPv4 /8.
    """
    network = _network(cidr)
    return bool(network) and network.prefixlen <= (7 if network.version == 4 else 16)


def is_wide_cidr(cidr: str) -> bool:
    """True for public ranges too large to belong to one office or partner."""
    if is_huge_cidr(cidr):
        return True
    network = _network(cidr)
    return bool(network) and network.is_global and network.prefixlen <= (16 if network.version == 4 else 32)


def _conditions(statement: dict):
    """Yield (operator, key, values), lowercased. "ForAllValues:" stays, because it also matches a missing key."""
    for operator, block in (statement.get("Condition") or {}).items():
        for key, values in block.items():
            yield (
                operator.lower().removeprefix("foranyvalue:"),
                key.lower(),
                [str(v) for v in as_list(values)],
            )


def is_restricted(statement: dict) -> bool:
    """True when a condition limits a wildcard principal to known callers."""
    for operator, key, values in _conditions(statement):
        # "...IfExists" and negated operators also match callers that lack the key, so they do not restrict.
        if operator not in _POSITIVE_OPERATORS or key not in _RESTRICTING_KEYS or not values:
            continue
        if key == "aws:sourceip":
            if not any(is_huge_cidr(v) for v in values):
                return True
        elif all(_names_someone(v) for v in values):
            return True
    return False


def _names_someone(value: str) -> bool:
    """False when wildcards leave open which account, organization or resource a condition value means."""
    wild = re.compile(r"[*?]")
    if value.startswith("arn:"):
        parts = value.split(":", 5)
        if len(parts) < 6:
            return not wild.search(value)
        account, resource = parts[4], parts[5]
        return not wild.search(account) if account else not wild.match(resource)  # S3 ARNs have no account
    # IDs can be followed by a path or a session name, where a wildcard is fine.
    start = re.split(r"[/:]", value)[0]
    return bool(start and not wild.search(start)) or bool(re.search(r"(?<!\d)\d{12}(?!\d)", value))


def has_wildcard_principal(statement: dict) -> bool:
    if "NotPrincipal" in statement:
        return True
    principal = statement.get("Principal")
    if isinstance(principal, dict):
        return "*" in as_list(principal.get("AWS"))
    return principal == "*"


def public_statements(document) -> list[dict]:
    return [s for s in allow_statements(document) if has_wildcard_principal(s) and not is_restricted(s)]


def external_accounts(document, known_accounts: set[str]) -> list[str]:
    """Account IDs granted access by principal that are not in known_accounts."""
    found = set()
    for statement in allow_statements(document):
        principal = statement.get("Principal")
        if not isinstance(principal, dict):
            continue
        for value in as_list(principal.get("AWS")):
            match = _ACCOUNT_IN_ARN.match(value)
            account = match.group(1) if match else value
            if re.fullmatch(r"\d{12}", account) and account not in known_accounts:
                found.add(account)
    return sorted(found)


def actions(statements: list[dict]) -> list[str]:
    return sorted({a for s in statements for a in as_list(s.get("Action") or "everything except NotAction")})


def has_external_id(document) -> bool:
    return any(key == "sts:externalid" for s in allow_statements(document) for _, key, _ in _conditions(s))


def unscoped_github_trust(document) -> bool:
    """A role that trusts GitHub Actions without limiting which repositories may use it."""
    for statement in allow_statements(document):
        principal = statement.get("Principal")
        federated = as_list(principal.get("Federated")) if isinstance(principal, dict) else []
        if not any("token.actions.githubusercontent.com" in f for f in federated):
            continue
        subjects = [
            v
            for operator, key, values in _conditions(statement)
            if key == "token.actions.githubusercontent.com:sub"
            and operator.removeprefix("forallvalues:") in _POSITIVE_OPERATORS  # GitHub always sends this key
            for v in values
        ]
        if not subjects or any(re.match(r"^(\*|repo:\*)", v) for v in subjects):
            return True
    return False


def grants_admin(document) -> bool:
    return any(
        "*" in as_list(s.get("Action")) and "*" in as_list(s.get("Resource")) and not s.get("Condition")
        for s in allow_statements(document)
    )
