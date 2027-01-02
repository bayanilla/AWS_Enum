"""Routes and network ACLs decide whether an open security group can really be reached."""

import pytest
from test_honest_results import EVERYONE, US, context, group, interface, tcp, titles, udp

from aws_enum import collect_regional as regional
from aws_enum import network_path
from aws_enum.analyze import analyze

OPEN = "Instance is open to the internet"
WIDE = "Instance is open to a very wide range of addresses"
HELD = "Instance is kept off the internet by its network path only"
INTERNET = {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1"}


def entry(number, action="allow", cidr="0.0.0.0/0", protocol="-1", ports=None, out=False):
    found = {
        "RuleNumber": number,
        "RuleAction": action,
        "CidrBlock": cidr,
        "Protocol": protocol,
        "Egress": out,
    }
    return found | ({"PortRange": {"From": ports[0], "To": ports[1]}} if ports else {})


ALLOW_OUT = entry(100, out=True)
DEFAULT = [entry(100), ALLOW_OUT, entry(32767, "deny"), entry(32767, "deny", out=True)]


def network(ctx, routes=(INTERNET,), entries=DEFAULT, main=False):
    links = [{"Main": True}] if main else [{"SubnetId": "subnet-1"}]
    table = {"RouteTableId": "rtb-1", "VpcId": "vpc-1", "Associations": links, "Routes": routes}
    acl = {"NetworkAclId": "acl-1", "Associations": [{"SubnetId": "subnet-1"}], "Entries": entries}
    if routes is not None:
        ctx.fact("route_tables", [network_path.route_table(table)])
    if entries is not None:
        ctx.fact("network_acls", [network_path.network_acl(acl)])


def scanned(*permissions, groups=("sg-1",), ips=("192.0.2.1",), ipv6=(), **path):
    ctx = context()
    ctx.fact("used_vpcs", set())
    group(ctx, *(permissions or [tcp(22, **EVERYONE)]))
    network(ctx, **path)
    host = ctx.asset("ec2", "instance", "i-1", state="running", details={"metadata_v2_required": True})
    interface(ctx, ips, groups, attached_to="i-1", subnet="subnet-1", vpc="vpc-1", ipv6=list(ipv6))
    analyze(ctx.scan, US)
    return host, titles(ctx)


def route(target, to="0.0.0.0/0", key="GatewayId", **more):
    return {"DestinationCidrBlock": to, key: target, **more}


@pytest.mark.parametrize("main", [True, False])
def test_an_internet_route_and_the_default_acl_change_nothing(main):
    host, found = scanned(main=main)
    assert host.public is True and set(found) == {OPEN}
    assert found[OPEN].detail.endswith("TCP 22 (SSH).")


@pytest.mark.parametrize(
    "routes",
    [
        [],
        [route("local", "10.0.0.0/16")],
        [route("nat-1", key="NatGatewayId")],
        [route("tgw-1", key="TransitGatewayId")],
        [route("igw-1", State="blackhole")],
        [route("igw-1", "203.0.113.0/24"), route("nat-1", key="NatGatewayId")],
        [{"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-1"}],
    ],
)
def test_no_way_back_to_the_internet(routes):
    host, found = scanned(routes=routes)
    assert host.public is False and set(found) == {HELD}
    assert "rtb-1" in found[HELD].detail and "anyone on TCP 22 (SSH)" in found[HELD].detail


@pytest.mark.parametrize(
    ("routes", "title"),
    [
        ([INTERNET, route("tgw-1", "52.0.0.0/8", key="TransitGatewayId")], OPEN),
        ([route("igw-1", "0.0.0.0/1"), route("igw-1", "128.0.0.0/1")], OPEN),
        ([route("igw-1", "0.0.0.0/1"), route("nat-1", key="NatGatewayId")], WIDE),
    ],
)
def test_the_most_specific_route_wins(routes, title):
    host, found = scanned(routes=routes)
    assert host.public is True and set(found) == {title}


@pytest.mark.parametrize(
    ("routes", "said"),
    [
        ([route("vpce-1")], "vpce-1"),
        ([route("eni-1", key="NetworkInterfaceId")], "eni-1"),
        ([{**INTERNET, "IgwFirewall": {"FirewallArn": "arn:firewall"}}], "arn:firewall"),
        ([{"DestinationPrefixListId": "pl-1", "GatewayId": "igw-1"}], "prefix list"),
        (None, "could not read its route table"),
    ],
)
def test_what_the_scan_cannot_judge_stays_reported(routes, said):
    host, found = scanned(routes=routes)
    assert host.public is True and said in found[OPEN].detail


def test_an_unread_acl_stays_reported():
    _, found = scanned(entries=None)
    assert "could not read its network ACL" in found[OPEN].detail


@pytest.mark.parametrize(
    ("entries", "title"),
    [
        ([ALLOW_OUT], HELD),
        ([entry(1, "deny", protocol="6", ports=(22, 22)), entry(2), ALLOW_OUT], HELD),
        ([entry(1), entry(2, "deny", protocol="6", ports=(22, 22)), ALLOW_OUT], OPEN),  # the first match wins
        ([entry(1, "deny", protocol="17"), entry(2), ALLOW_OUT], OPEN),
        ([entry(1, cidr="203.0.113.0/24"), ALLOW_OUT], HELD),
        ([entry(1, cidr="52.0.0.0/8"), ALLOW_OUT], WIDE),
        # Blocking some addresses does not make it private.
        ([entry(1, "deny", "198.51.100.7/32"), entry(2, "deny", "45.0.0.0/8"), entry(3), ALLOW_OUT], OPEN),
        # Answers must be able to leave.
        ([entry(1)], HELD),
        ([entry(1), entry(1, protocol="6", ports=(443, 443), out=True)], OPEN),
        ([entry(1), entry(1, "deny", out=True), entry(2, out=True)], HELD),
    ],
)
def test_network_acl(entries, title):
    host, found = scanned(entries=entries)
    assert set(found) == {title}
    assert host.public is (title == OPEN)


def test_only_the_ports_that_get_through_are_named():
    web = [entry(1, protocol="6", ports=(443, 443)), entry(2, protocol="6", ports=(1024, 65535)), ALLOW_OUT]
    host, found = scanned({"IpProtocol": "-1", **EVERYONE}, entries=web)
    assert host.details["reachable_ports"] == "TCP 443, TCP 1024-65535"
    assert "acl-1" in host.details["held_back_by"][0]
    _, found = scanned(tcp(443, **EVERYONE), tcp(22, **EVERYONE), entries=web)
    assert found[OPEN].severity == "low" and found[OPEN].detail.endswith("on TCP 443.")


def test_all_traffic_stays_all_traffic():
    host, _ = scanned({"IpProtocol": "-1", **EVERYONE})
    assert host.details["reachable_ports"] == "all ports"


def test_udp_does_not_need_an_answer():
    _, found = scanned(udp(53, **EVERYONE), entries=[entry(1)])
    assert set(found) == {OPEN}


def test_ipv6_uses_its_own_routes():
    rule = tcp(22, Ipv6Ranges=[{"CidrIpv6": "::/0"}])
    acl = [{**entry(1), "CidrBlock": None, "Ipv6CidrBlock": "::/0"}]
    acl.append({**acl[0], "Egress": True})
    for target, title in ((("GatewayId", "igw-1"), OPEN), (("EgressOnlyInternetGatewayId", "eigw-1"), HELD)):
        routes = [{"DestinationIpv6CidrBlock": "::/0", target[0]: target[1]}]
        _, found = scanned(rule, ips=(), ipv6=["2600::1"], routes=routes, entries=acl)
        assert set(found) == {title}


def test_an_unread_group_does_not_matter_without_a_route():
    assert scanned(groups=["sg-unread"], routes=[])[0].public is False
    assert scanned(groups=["sg-unread"])[0].public is None


@pytest.mark.parametrize("routed", [True, False])
def test_databases(routed):
    ctx = context()
    group(ctx, tcp(5432, **EVERYONE))
    network(ctx, routes=[INTERNET] if routed else [])
    details = {"ports": [5432], "publicly_accessible": True, "security_groups": ["sg-1"], "vpc": "vpc-1"}
    database = ctx.asset("rds", "database", "db", details={**details, "subnets": ["subnet-1"]})
    # Redshift does not name its subnets, so they come from the network interface with the same address.
    interface(ctx, ips=(), vpc="vpc-1", subnet="subnet-1", private_ips=["10.0.0.5"])
    cluster = ctx.asset("redshift", "data warehouse", "dw", details={**details, "private_ips": ["10.0.0.5"]})
    analyze(ctx.scan, US)
    assert database.public is routed and cluster.public is routed
    assert ("Database is open to the internet" in titles(ctx)) is routed
    if not routed:
        assert "rtb-1" in titles(ctx)["Database has a public address"].detail


@pytest.mark.parametrize("groups", [["sg-1"], []])
@pytest.mark.parametrize(
    ("subnets", "public"), [(["subnet-1"], True), (["subnet-2"], False), (["subnet-1", "subnet-2"], True)]
)
def test_one_reachable_subnet_is_enough_for_a_load_balancer(groups, subnets, public):
    balancer = {
        "LoadBalancerArn": "arn:lb",
        "LoadBalancerName": "lb",
        "Scheme": "internet-facing",
        "VpcId": "vpc-1",
        "SecurityGroups": groups,
        "AvailabilityZones": [{"SubnetId": s} for s in subnets],
    }
    ctx = context(
        describe_load_balancers={"LoadBalancers": [balancer]},
        describe_listeners={"Listeners": [{"Port": 443, "Protocol": "TCP"}]},
        describe_route_tables={
            "RouteTables": [
                {
                    "RouteTableId": "rtb-1",
                    "VpcId": "vpc-1",
                    "Associations": [{"SubnetId": "subnet-1"}],
                    "Routes": [INTERNET],
                },
                {"RouteTableId": "rtb-2", "VpcId": "vpc-1", "Associations": [{"Main": True}], "Routes": []},
            ]
        },
        describe_network_acls={
            "NetworkAcls": [
                {
                    "NetworkAclId": "acl-1",
                    "Associations": [{"SubnetId": "subnet-1"}, {"SubnetId": "subnet-2"}],
                    "Entries": DEFAULT,
                }
            ]
        },
    )
    for collect in (regional.load_balancers, regional.route_tables, regional.network_acls):
        collect(ctx)
    group(ctx, tcp(443, **EVERYONE))
    analyze(ctx.scan, US)
    assert ctx.scan.assets["arn:lb"].public is public
    assert ("Load balancer faces the internet" in titles(ctx)) is public
    assert ("Load balancer is kept off the internet by its network path only" in titles(ctx)) is not public


def test_a_database_is_looked_for_in_its_own_zones():
    def subnet(name, zone):
        return {"SubnetIdentifier": name, "SubnetAvailabilityZone": {"Name": zone}}

    subnets = {"DBSubnetGroup": {"Subnets": [subnet("subnet-a", "a"), subnet("subnet-b", "b")]}}
    assert regional._database_subnets({**subnets, "AvailabilityZone": "b"}) == ["subnet-b"]
    assert regional._database_subnets(subnets) == ["subnet-a", "subnet-b"]
    assert regional._database_subnets({}) == []
