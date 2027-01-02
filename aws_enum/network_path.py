"""What routes and network ACLs leave of the access that security groups allow.

A rule here is an inbound security group rule with one more entry, "from_addresses": the addresses that it
lets in. Limiting a rule can split it, because a network ACL can treat each port and address differently.
"""

from __future__ import annotations

from typing import NamedTuple

from .addresses import Addresses, is_wide, parse
from .model import Asset, Scan

_PROTOCOLS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}
_ICMP = {4: "icmp", 6: "icmpv6"}
# Routes to these do not carry answers to a connection that came in through an internet gateway. Anything else
# that is not an internet gateway, such as a firewall endpoint, might.
_NO_WAY_BACK = ("local", "nat-", "eigw-", "tgw-", "vgw-", "pcx-", "lgw-", "cagw-", "arn:")
_LAST_PORT = 65535


def route_table(table: dict) -> dict:
    """The parts of a route table that decide where internet traffic goes."""
    routes = []
    for r in table.get("Routes", []):
        # A route names its target in one of many fields, and an instance also by its network interface.
        target = next(
            (
                r[key]
                for key in (
                    "GatewayId",
                    "NatGatewayId",
                    "EgressOnlyInternetGatewayId",
                    "TransitGatewayId",
                    "VpcPeeringConnectionId",
                    "LocalGatewayId",
                    "CarrierGatewayId",
                    "CoreNetworkArn",
                    "OdbNetworkArn",
                    "NetworkInterfaceId",
                    "InstanceId",
                )
                if r.get(key)
            ),
            "an unknown target",
        )
        to = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock")
        routes.append(
            {
                "to": to,
                "target": target,
                "active": r.get("State") != "blackhole",
                "firewall": (r.get("IgwFirewall") or {}).get("FirewallArn"),  # inspects traffic on the way
            }
        )
    links = table.get("Associations", [])
    return {
        "id": table["RouteTableId"],
        "vpc": table.get("VpcId"),
        "main": any(a.get("Main") for a in links),
        "subnets": [a["SubnetId"] for a in links if a.get("SubnetId")],
        "routes": routes,
    }


def network_acl(acl: dict) -> dict:
    entries = []
    for e in sorted(acl.get("Entries", []), key=lambda e: e["RuleNumber"]):
        ports = e.get("PortRange") or {}
        entries.append(
            {
                "out": e["Egress"],
                "allow": e["RuleAction"] == "allow",
                "protocol": _PROTOCOLS.get(e["Protocol"], e["Protocol"]),
                "addresses": parse(e.get("CidrBlock") or e.get("Ipv6CidrBlock") or ""),
                "from": ports.get("From", 0),
                "to": ports.get("To", _LAST_PORT),
                "one_icmp_type": (e.get("IcmpTypeCode") or {}).get("Type", -1) != -1,
            }
        )
    return {
        "id": acl["NetworkAclId"],
        "subnets": [a["SubnetId"] for a in acl.get("Associations", [])],
        "entries": entries,
    }


class Result(NamedTuple):
    rules: list[dict]  # what still gets through
    held_by: list[str]  # what stopped the rest, worded for the analyst
    unsure: list[str]  # what the scan could not judge


class Paths:
    """The ways into the subnets of one account."""

    def __init__(self, scan: Scan, account: str):
        self.tables: dict[str, dict] = {}  # by subnet, and by VPC for the main table
        self.acls: dict[str, dict] = {}  # by subnet
        for (owner, _, name), value in scan.facts.items():
            if owner != account:
                continue
            if name == "route_tables":
                for table in value:
                    self.tables.update(dict.fromkeys(table["subnets"], table))
                    if table["main"]:
                        self.tables[table["vpc"]] = table
            elif name == "network_acls":
                for acl in value:
                    self.acls.update(dict.fromkeys(acl["subnets"], acl))

    def limit(self, asset: Asset, rules: list[dict]) -> Result:
        """Apply routes and network ACLs to rules. Being reachable through one subnet is enough.

        What could not be read does not limit anything, so that a missing permission never hides an exposure.
        """
        subnets = asset.details.get("subnets") or [asset.details.get("subnet")]
        left, held_by, unsure = [], [], []
        for subnet in subnets:
            through, held, doubts = self._through(subnet, asset.details.get("vpc"), rules)
            left += [r for r in through if r not in left]
            held_by += held
            unsure += doubts
        return Result(left, list(dict.fromkeys(held_by)), list(dict.fromkeys(unsure)))

    def _through(self, subnet: str | None, vpc: str | None, rules: list[dict]) -> Result:
        table = self.tables.get(subnet) or self.tables.get(vpc) if subnet else None
        acl = self.acls.get(subnet)
        held, unsure = [], []
        if not table or not acl:
            missing = " or ".join(
                name for name, found in (("route table", table), ("network ACL", acl)) if not found
            )
            unsure.append(f"The scan could not read its {missing}, so check that connections get through.")
        if table:
            routed = []
            for r in rules:
                back, via = _way_back(table, r["from_addresses"])
                if is_wide(back):
                    routed.append(_narrowed(r, back))
                    unsure += [
                        f"Its internet traffic goes through {v}, which the scan cannot judge." for v in via
                    ]
                else:
                    held.append(f"route table {table['id']} has no route to an internet gateway")
            rules = routed
        if acl:
            passed = [(r, [p for p in _pass(acl, r) if is_wide(p["from_addresses"])]) for r in rules]
            if any(parts != [r] for r, parts in passed):
                held.append(f"network ACL {acl['id']} blocks it")
            rules = [p for _, parts in passed for p in parts]
        return Result(rules, held, unsure)


def _narrowed(rule: dict, addresses: Addresses, **changes) -> dict:
    return {**rule, **changes, "from_addresses": addresses}


def _way_back(table: dict, sources: Addresses) -> tuple[Addresses, list[str]]:
    """The sources that answers can reach through an internet gateway, and what else is on the way.

    The most specific route wins, so routes are applied from the widest to the narrowest.
    """
    back, through = Addresses(sources.version), {}
    routes = [(parse(r["to"]), r) for r in table["routes"] if r["to"]]
    routes = [(to, r) for to, r in routes if to and to.version == sources.version]
    routes.sort(key=lambda item: item[0].ranges[0][0] - item[0].ranges[0][1])
    for to, r in routes:
        through = {target: left for target, a in through.items() if (left := a.without(to)).ranges}
        if not r["active"] or r["target"].startswith(_NO_WAY_BACK):
            back = back.without(to)
            continue
        back = back.union(to)
        if r["firewall"] or not r["target"].startswith("igw-"):
            through[r["firewall"] or r["target"]] = to
    # A route to a prefix list does not say which addresses it covers.
    for r in table["routes"]:
        if not r["to"] and r["active"] and not r["target"].startswith(_NO_WAY_BACK):
            if not is_wide(back.only(sources)):
                return sources, [f"a prefix list route to {r['target']}"]
    return back.only(sources), [t for t, a in through.items() if is_wide(a.only(sources))]


def _allowed(entries: list[dict], protocol: str, port: int, addresses: Addresses) -> Addresses:
    """The first entry that matches decides, and no match means no."""
    allowed, undecided = Addresses(addresses.version), addresses
    for e in entries:
        if not e["addresses"] or e["addresses"].version != addresses.version:
            continue
        if e["protocol"] not in ("-1", protocol):
            continue
        if e["protocol"] in ("tcp", "udp") and not e["from"] <= port <= e["to"]:
            continue
        if e["protocol"] in _ICMP.values() and e["one_icmp_type"] and not e["allow"]:
            continue  # the other types still get through
        if e["allow"]:
            allowed = allowed.union(undecided.only(e["addresses"]))
        undecided = undecided.without(e["addresses"])
        if not undecided.ranges:
            break
    return allowed


def _spans(entries: list[dict], protocol: str, low: int, high: int) -> list[tuple[int, int]]:
    """Cut a port range where the entries change, so that each part is treated the same."""
    starts = {low}
    for e in entries:
        if e["protocol"] == protocol:
            starts |= {p for p in (e["from"], e["to"] + 1) if low < p <= high}
    ordered = sorted(starts)
    return list(zip(ordered, [s - 1 for s in ordered[1:]] + [high], strict=True))


def _pass(acl: dict, rule: dict) -> list[dict]:
    """The parts of a rule that a network ACL lets through."""
    sources, protocol = rule["from_addresses"], rule["protocol"]
    inbound = [e for e in acl["entries"] if not e["out"]]
    outbound = [e for e in acl["entries"] if e["out"]]

    # Network ACLs do not remember connections, so the answers need an outbound entry. The caller picks the port
    # that answers go to, so one open port is enough.
    def answered() -> Addresses:
        found = Addresses(sources.version)
        for start, _ in _spans(outbound, "tcp", 1, _LAST_PORT):
            found = found.union(_allowed(outbound, "tcp", start, sources))
        return found

    if protocol == "-1":
        if all(e["protocol"] == "-1" for e in inbound):
            through = _allowed(inbound, "-1", 0, sources)
            if through.only(answered()) == through:
                return [_narrowed(rule, through)] if through.ranges else []
        named = {e["protocol"] for e in inbound} - {"-1", "tcp", "udp", *_ICMP.values()}
        parts = [{"protocol": p, "from": 0, "to": _LAST_PORT} for p in ("tcp", "udp")]
        parts += [{"protocol": p, "from": None, "to": None} for p in (_ICMP[sources.version], *sorted(named))]
        return [found for part in parts for found in _pass(acl, {**rule, **part})]
    if protocol not in ("tcp", "udp"):
        through = _allowed(inbound, protocol, 0, sources)
        return [_narrowed(rule, through)] if through.ranges else []

    back = answered() if protocol == "tcp" else sources
    low, high = rule["from"] or 0, _LAST_PORT if rule["to"] is None else rule["to"]
    parts: list[dict] = []
    for start, end in _spans(inbound, protocol, low, high):
        through = _allowed(inbound, protocol, start, sources).only(back)
        if not through.ranges:
            continue
        if parts and parts[-1]["to"] == start - 1 and parts[-1]["from_addresses"] == through:
            parts[-1]["to"] = end
        else:
            parts.append(_narrowed(rule, through, **{"from": start, "to": end}))
    return parts
