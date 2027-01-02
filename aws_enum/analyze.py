"""Conclusions that need more than one resource: what the internet can reach, and what responders can see."""

from __future__ import annotations

from collections import defaultdict

from . import policy
from .context import blocked_by_organization
from .model import Asset, Check, Finding, Gap, Scan

SENSITIVE_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    135: "Windows RPC",
    445: "SMB",
    1433: "SQL Server",
    1521: "Oracle",
    2375: "Docker",
    2379: "etcd",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5439: "Redshift",
    5601: "Kibana",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM",
    6379: "Redis",
    6443: "Kubernetes",
    9200: "Elasticsearch",
    10250: "Kubelet",
    11211: "Memcached",
    27017: "MongoDB",
}
WEB_PORTS = {80, 443}

_OFF = {
    "CloudTrail": (
        "high",
        "CloudTrail is not recording",
        "There is no lasting record of who did what.",
        "Create a trail that covers all regions, ideally for the whole organization.",
    ),
    "GuardDuty": (
        "medium",
        "GuardDuty is off",
        "Threat detection will not raise alerts.",
        "Turn on GuardDuty in every region you use.",
    ),
    "Config": (
        "low",
        "AWS Config is not recording",
        "There is no history of how resources changed.",
        "Turn on a Config recorder for all resource types.",
    ),
    "Security Hub": (
        "low",
        "Security Hub is off",
        "Findings from other services are not gathered in one place.",
        "Turn on Security Hub if you use it as your central view.",
    ),
    "Access Analyzer": (
        "low",
        "No Access Analyzer found",
        "AWS is not checking continuously for resources shared outside the account.",
        "Create an analyzer, or confirm that an organization analyzer covers this account.",
    ),
    "VPC flow logs": (
        "medium",
        "VPC flow logs are missing",
        "Network connections are not recorded for some networks in use.",
        "Turn on flow logs for each VPC that is in use.",
    ),
    "Host access": (
        "low",
        "Running instances are out of reach of Systems Manager",
        "Responders cannot use Systems Manager to run commands on them or collect evidence.",
        "Install the agent and attach an instance profile that allows Systems Manager.",
    ),
}
_PARTIAL = {
    "CloudTrail": (
        "medium",
        "CloudTrail records only some activity",
        "Some management events are not kept, so the record of who did what has holes.",
        "Set the trail to record all management events, both read and write.",
    ),
    "Config": (
        "low",
        "AWS Config records only some resource types",
        "Changes to the other resource types leave no history.",
        "Set the recorder to record all resource types.",
    ),
    "VPC flow logs": (
        "medium",
        "VPC flow logs cover only some traffic",
        "Some network connections are not recorded.",
        "Turn on flow logs for all traffic in each VPC that is in use.",
    ),
    "Host access": (
        "low",
        "Some running instances are out of reach of Systems Manager",
        "Responders cannot use Systems Manager to run commands on them or collect evidence.",
        "Install the agent and attach an instance profile that allows Systems Manager.",
    ),
}
_FAILING = {
    "CloudTrail": (
        "high",
        "CloudTrail logs are failing to arrive",
        "The trail is on, but AWS reports errors when it delivers the logs.",
        "Fix the access policy of the place the logs go to, then check that new files arrive.",
    ),
    "Config": (
        "medium",
        "AWS Config is failing to record or deliver",
        "The recorder is on, but AWS reports errors.",
        "Check the recorder's role and the access policy of its bucket.",
    ),
    "VPC flow logs": (
        "medium",
        "VPC flow logs are failing to arrive",
        "Flow logs are on, but AWS reports errors when it delivers them.",
        "Check the flow log's role and the access policy of the place the logs go to.",
    ),
}


def analyze(scan: Scan, account: str) -> None:
    _blocked_regions(scan, account)
    _blocked_sources(scan, account)
    assets = [a for a in scan.assets.values() if a.account == account]
    groups = {a.id: a for a in assets if a.type == "security group"}
    _network_exposure(scan, assets, groups)
    _old_metadata(scan, assets)
    _unencrypted(scan, assets)
    _flow_logs(scan, account, assets)
    _host_access(scan, account, assets)
    _missing_sources(scan, account)
    _untagged_gap(scan, account)


def _blocked_regions(scan: Scan, account: str) -> None:
    """Report regions that an organization policy closes once, not as one refusal per service and region."""
    record = next((a for a in scan.accounts if a.id == account), None)
    refusals = {
        region: gap.message
        for (owner, region, what, reason), gap in scan.gaps.items()
        if owner == account and what == "EC2 instances" and reason == "denied"
    }
    # AWS does not always name the policy. A refusal here while another region answers means the same thing.
    another_answers = bool(record) and any(r not in refusals for r in record.regions)
    blocked = sorted(
        r for r, message in refusals.items() if another_answers or blocked_by_organization(message)
    )
    if not blocked:
        return
    record.blocked = blocked
    record.regions = [r for r in record.regions if r not in blocked]
    refused = [k for k in scan.gaps if k[0] == account and k[1] in blocked and k[3] == "denied"]
    count = sum(scan.gaps.pop(key).count for key in refused)
    scan.checks = [
        c for c in scan.checks if not (c.account == account and c.region in blocked and c.status == "unknown")
    ]
    scan.add_gap(
        Gap(
            account,
            blocked[0] if len(blocked) == 1 else "multiple",
            "Regions that are closed to this account",
            "denied",
            f"A policy denies most calls in {', '.join(blocked)}. This is normal for accounts that "
            "are limited to a home region. Anything created there before the policy applied would not be listed.",
            count,
        )
    )


def _blocked_sources(scan: Scan, account: str) -> None:
    for check in scan.checks:
        gap = scan.gaps.get((check.account, check.region, check.source, "denied"))
        if (
            check.account == account
            and check.status == "unknown"
            and gap
            and blocked_by_organization(gap.message)
        ):
            check.status = "blocked"
            check.note = (
                "An organization policy denies this service here, so the scan cannot read it. New AWS accounts do not "
                "include every service. Help explains what that means."
            )


def _open_rules(
    asset: Asset, groups: dict[str, Asset], version: int | None = None, wanted=policy.is_open_cidr
) -> list[dict]:
    rules = []
    for group in asset.details.get("security_groups", []):
        for rule in groups[group].details.get("inbound_rules", []) if group in groups else []:
            if wanted(rule["source"]) and (version is None or (":" in rule["source"]) == (version == 6)):
                rules.append(rule)
    return rules


def _unread_groups(asset: Asset, groups: dict[str, Asset]) -> bool:
    return any(g not in groups for g in asset.details.get("security_groups", []))


def _covers(rule: dict, port: int) -> bool:
    if rule["protocol"] == "-1":
        return True
    return rule["protocol"] in ("tcp", "udp") and (rule["from"] or 0) <= port <= (
        65535 if rule["to"] is None else rule["to"]
    )


def describe_rules(rules: list[dict]) -> tuple[str, str]:
    """Severity and a readable list of ports for a set of internet-open rules."""
    if any(r["protocol"] == "-1" for r in rules):
        return "critical", "all ports"
    labels = {}
    worst = "low"
    for r in rules:
        if r["protocol"] not in ("tcp", "udp"):
            labels.setdefault(r["protocol"].upper().replace("ICMPV6", "ICMP"))
            continue
        low, high = r["from"] or 0, 65535 if r["to"] is None else r["to"]
        span = str(low) if low == high else f"{low}-{high}"
        named = (
            [name for port, name in SENSITIVE_PORTS.items() if _covers(r, port)]
            if r["protocol"] == "tcp"
            else []
        )
        if high - low >= 1000:
            worst = "critical" if high - low > 60000 else "high"
        elif named and worst != "critical":
            worst = "high"
        elif worst == "low" and not (low == high and low in WEB_PORTS):
            worst = "medium"
        suffix = f" ({named[0]})" if named and low == high else ""
        labels.setdefault(f"{r['protocol'].upper()} {span}{suffix}")
    return worst, ", ".join(labels)


def _network_exposure(scan: Scan, assets: list[Asset], groups: dict[str, Asset]) -> None:
    instances = {a.id: a for a in assets if a.type == "instance"}
    attached = {g for a in assets if a.type != "security group" for g in a.details.get("security_groups", [])}
    exposed: dict[str, tuple[Asset, list[dict], set[str]]] = {}

    def was_read(asset: Asset, fact: str) -> bool:
        return (asset.account, asset.region, fact) in scan.facts

    wide: dict[str, tuple[Asset, list[dict], list[dict]]] = {}
    for a in assets:
        if a.type != "network interface":
            continue
        # Interfaces of load balancers and databases are reported once, on the load balancer or database itself.
        kind = a.details.get("kind")
        balancer = kind in ("network_load_balancer", "load_balancer", "gateway_load_balancer")
        balancer = balancer or a.name.startswith("ELB ")
        balancers_read = was_read(a, "load_balancers_read") and was_read(a, "classic_load_balancers_read")
        database = a.name.startswith("RDSNetworkInterface")
        elsewhere = (balancer and balancers_read) or (database and was_read(a, "databases_read"))
        target = instances.get(a.details.get("attached_to"), a)
        addressed = a.details.get("public_ips") or a.details.get("ipv6")
        no_groups = not a.details.get("security_groups")
        if addressed and (_unread_groups(a, groups) or (balancer and not elsewhere and no_groups)):
            for asset in (a, target):
                asset.public = asset.public or None
        rules = _open_rules(a, groups, 4) if a.details.get("public_ips") else []
        addresses = set(a.details.get("public_ips", [])) if rules else set()
        if a.details.get("ipv6") and (rules6 := _open_rules(a, groups, 6)):
            rules = rules + rules6
            addresses |= set(a.details["ipv6"])
        if addressed and not elsewhere:
            partly = _open_rules(a, groups, 4, policy.is_wide_cidr) if a.details.get("public_ips") else []
            partly += _open_rules(a, groups, 6, policy.is_wide_cidr) if a.details.get("ipv6") else []
            if partly:
                _, known_partly, known_open = wide.setdefault(target.key, (target, [], []))
                known_partly += partly
                known_open += rules
        if not rules:
            continue
        a.public = True
        if elsewhere:
            continue
        _, known_rules, known_addresses = exposed.setdefault(target.key, (target, [], set()))
        known_rules += rules
        known_addresses |= addresses

    for target, rules, addresses in exposed.values():
        target.public = True
        severity, ports = describe_rules(rules)
        target.details["reachable_ports"] = ports
        _add(
            scan,
            target,
            severity,
            f"{target.type.capitalize()} is open to the internet",
            f"{', '.join(sorted(addresses))} accepts connections from anywhere on {ports}.",
            "Limit the security group to known addresses, or put the service behind a load balancer or VPN.",
        )
        if target.type == "instance" and not target.details.get("metadata_v2_required"):
            _add(
                scan,
                target,
                "medium",
                "Internet-facing instance allows old metadata requests",
                "A web flaw on this host could be used to steal its role credentials (IMDSv1).",
                "Require IMDSv2 on the instance.",
            )

    for a in instances.values():
        if a.state != "terminated" and not a.public and not was_read(a, "used_vpcs"):
            a.public = None  # its network interfaces, which hold its addresses, could not be read

    for a in assets:
        if a.type in ("database", "data warehouse") and a.details.get("publicly_accessible"):
            ports = a.details.get("ports", [])
            rules = [r for r in _open_rules(a, groups) if any(_covers(r, p) for p in ports)]
            a.public = bool(rules) or (None if _unread_groups(a, groups) else False)
            _wide(scan, wide, a, groups, ports)
            what = a.type.capitalize()
            if rules:
                _add(
                    scan,
                    a,
                    "critical",
                    f"{what} is open to the internet",
                    f"It has a public address and accepts connections from anywhere on port {ports[0]}.",
                    "Turn off public access and limit the security group.",
                )
            else:
                _add(
                    scan,
                    a,
                    "low",
                    f"{what} has a public address",
                    "Its security groups could not all be read, so it may be open to everyone."
                    if a.public is None
                    else "No security group rule opens it to everyone, but one rule change would.",
                    "Turn off public access if nothing outside the VPC needs it.",
                )
        elif a.type == "load balancer" and a.details.get("scheme") == "internet-facing":
            own_groups = a.details.get("security_groups", [])
            ports_read = a.details.get("ports") != "unknown"
            ports = a.details.get("ports", []) if ports_read else []
            rules = _open_rules(a, groups)
            # A network load balancer without security groups accepts everything on its listener ports.
            reachable = [p for p in ports if not own_groups or any(_covers(r, p) for r in rules)]
            unread = not ports_read or (ports and _unread_groups(a, groups))
            a.public = bool(reachable) or (None if unread else False)
            _wide(scan, wide, a, groups, ports)
            if reachable:
                a.details["reachable_ports"] = ", ".join(map(str, reachable))
                only_web = set(reachable) <= WEB_PORTS
                _add(
                    scan,
                    a,
                    "low" if only_web else "medium",
                    "Load balancer faces the internet",
                    f"{a.details.get('dns')} accepts connections from anywhere on port {a.details['reachable_ports']}.",
                    "Confirm that this service is meant to be public.",
                )

    for target, rules, open_rules in wide.values():
        rules = [r for r in rules if not any(_contains(o, r) for o in open_rules)]
        if not rules:
            continue  # the same ports are already reported as open to everyone
        severity, ports = describe_rules(rules)
        _add(
            scan,
            target,
            "medium" if severity in ("critical", "high") else "low",
            f"{target.type.capitalize()} is open to a very wide range of addresses",
            f"Not the whole internet, but {', '.join(sorted({r['source'] for r in rules}))} can reach it on {ports}.",
            "Limit the security group to the addresses that need access.",
        )

    for g in groups.values():
        rules = [r for r in g.details.get("inbound_rules", []) if policy.is_open_cidr(r["source"])]
        if not rules:
            continue
        severity, ports = describe_rules(rules)
        g.details["open_ports"] = ports
        if g.id not in attached and severity in ("critical", "high"):
            _add(
                scan,
                g,
                "low",
                "Unused security group is open to the internet",
                f"It allows {ports} from anywhere. We found nothing using it, but anything attached to it would be exposed.",
                "Delete the group or tighten its rules.",
            )


def _old_metadata(scan: Scan, assets: list[Asset]) -> None:
    """IMDSv1 on hosts that the internet cannot reach. Internet-facing hosts are reported above, more severely."""
    for a in assets:
        if (
            a.type == "instance"
            and a.state in ("running", "stopped")
            and not a.public
            and a.details.get("instance_profile")  # without a role there are no credentials to steal
            and a.details.get("metadata_v2_required") is False
        ):
            _add(
                scan,
                a,
                "low",
                "Instance allows old metadata requests",
                "IMDSv1 is still allowed. A request forgery flaw in any app on this host could read its role "
                "credentials, even though the host does not face the internet.",
                "Require IMDSv2 on the instance, and set it as the account default for new instances.",
            )


# type: (name in the title, severity, how to fix it). AWS cannot encrypt most of these in place.
_UNENCRYPTED = {
    "volume": (
        "EBS volume",
        "low",
        "Copy it through an encrypted snapshot and swap the volume, and turn on EBS encryption by default.",
    ),
    "snapshot": ("EBS snapshot", "low", "Copy it with encryption on, then delete this copy."),
    "file system": ("EFS file system", "low", "Create an encrypted file system and copy the data across."),
    "database": (
        "Database",
        "medium",
        "Restore an encrypted copy from a snapshot and switch the application over.",
    ),
    "database cluster": (
        "Database cluster",
        "medium",
        "Restore an encrypted copy from a snapshot and switch the application over.",
    ),
    "database snapshot": (
        "Database snapshot",
        "medium",
        "Copy it with encryption on, then delete this copy.",
    ),
    "data warehouse": (
        "Data warehouse",
        "medium",
        "Turn on encryption for the cluster. Redshift can do it in place.",
    ),
}


def _unencrypted(scan: Scan, assets: list[Asset]) -> None:
    """Storage that AWS said is not encrypted. S3 is left out: AWS has encrypted every new object since 2023."""
    for a in assets:
        if a.type not in _UNENCRYPTED or a.details.get("encrypted") is not False:
            continue  # encrypted, or AWS did not say
        if a.type == "database" and a.details.get("cluster"):
            continue  # reported once, on the cluster
        if a.state in ("deleting", "deleted"):
            continue
        name, severity, next_step = _UNENCRYPTED[a.type]
        _add(
            scan,
            a,
            severity,
            f"{name} is not encrypted",
            "Anyone who gets a copy can read it, and a KMS key policy cannot limit who uses it.",
            next_step,
        )


def _wide(scan: Scan, wide: dict, asset: Asset, groups: dict[str, Asset], ports: list[int]) -> None:
    rules = [
        r for r in _open_rules(asset, groups, wanted=policy.is_wide_cidr) if any(_covers(r, p) for p in ports)
    ]
    if rules:
        wide[asset.key] = (asset, rules, _open_rules(asset, groups))


def _contains(outer: dict, inner: dict) -> bool:
    """True when every port that the inner rule opens is also opened by the outer one."""
    if outer["protocol"] == "-1":
        return True
    if outer["protocol"] != inner["protocol"]:
        return False
    return inner["protocol"] not in ("tcp", "udp") or (
        _covers(outer, inner["from"] or 0) and _covers(outer, 65535 if inner["to"] is None else inner["to"])
    )


def _add(scan: Scan, asset: Asset, severity: str, title: str, detail: str, next_step: str) -> None:
    scan.add(
        Finding(
            severity, "exposure", title, detail, next_step, asset.account, asset.region, asset.key, asset.name
        )
    )


def _regions(scan: Scan, account: str) -> list[str]:
    return next((a.regions for a in scan.accounts if a.id == account), [])


def _flow_logs(scan: Scan, account: str, assets: list[Asset]) -> None:
    for region in _regions(scan, account):
        used = scan.facts.get((account, region, "used_vpcs"))
        logged = scan.facts.get((account, region, "flow_logs"))
        if used is None or logged is None:
            scan.add(
                Check(account, region, "VPC flow logs", "unknown", "Could not read networks or flow logs.")
            )
            continue
        used = used - {None}
        failing = scan.facts.get((account, region, "flow_logs_failing"), {})
        both = {"ACCEPT", "REJECT"}
        children = defaultdict(set)
        for a in assets:
            if a.region == region and a.type in ("subnet", "network interface"):
                children[a.details.get("vpc")].add(a.id)
        covered = {v for v in used if logged.get(v, set()) >= both}
        partly = {v for v in used - covered if ({v} | children[v]) & logged.keys()}
        broken = {v: r for v in sorted(used - covered) for r in sorted({v} | children[v]) if r in failing}
        partly |= broken.keys()
        missing = sorted(used - covered - partly)
        if not used:
            status, note = "n/a", "No network in use."
        elif covered == used:
            status, note = "on", f"{len(used)} of {len(used)} networks in use."
        else:
            status = "partial" if covered or partly else "off"
            note = f"{len(covered)} of {len(used)} networks in use are fully logged."
            if missing:
                note += f" Not logged: {', '.join(missing)}."
            some = sorted(partly - broken.keys())
            if some:
                note += f" Only some traffic or subnets logged: {', '.join(some)}."
            if broken:
                errors = "; ".join(f"{resource}: {failing[resource]}" for resource in broken.values())
                note += f" AWS reports delivery errors. {errors}."
        scan.add(Check(account, region, "VPC flow logs", status, note, failing=bool(used) and bool(broken)))


def _host_access(scan: Scan, account: str, assets: list[Asset]) -> None:
    for region in _regions(scan, account):
        running = [a for a in assets if a.region == region and a.type == "instance" and a.state == "running"]
        managed = scan.facts.get((account, region, "managed_hosts"))
        listed = (account, region, "instances_read") in scan.facts
        if managed is None or not listed:
            scan.add(
                Check(account, region, "Host access", "unknown", "Could not read Systems Manager hosts.")
            )
            continue
        for a in running:
            a.details["systems_manager_online"] = a.id in managed
        missing = [a for a in running if a.id not in managed]
        if not running:
            status, note = "n/a", "No running instances."
        else:
            status = "on" if not missing else "off" if len(missing) == len(running) else "partial"
            note = f"{len(running) - len(missing)} of {len(running)} running instances are online."
            if missing:
                names = ", ".join(a.name for a in missing[:5])
                note += f" Missing: {names}{' and more' if len(missing) > 5 else ''}."
        scan.add(Check(account, region, "Host access", status, note))


def _missing_sources(scan: Scan, account: str) -> None:
    """One finding per data source and account, not one per region."""
    missing = defaultdict(list)
    for c in scan.checks:
        if c.account == account and c.status in ("off", "partial"):
            wording = _FAILING if c.failing else _PARTIAL if c.status == "partial" else _OFF
            missing[wording[c.source]].append(c)
    for (severity, title, detail, next_step), checks in missing.items():
        regions = sorted(c.region for c in checks)
        total = len({c.region for c in scan.checks if c.account == account})
        if checks[0].status == "partial":
            notes = list(dict.fromkeys(c.note for c in checks))
            detail += f" {' '.join(notes[:3])}" + (" See the table for the rest." if len(notes) > 3 else "")
        where = f"Affects {len(regions)} of {total} regions scanned: {', '.join(regions)}."
        scan.add(
            Finding(
                severity,
                "visibility",
                title,
                f"{detail} {where}",
                next_step,
                account,
                regions[0] if len(regions) == 1 else "multiple",
            )
        )


def _untagged_gap(scan: Scan, account: str) -> None:
    """Say once per account where untagged resources in other services could not be found."""
    regions = [r for r in _regions(scan, account) if scan.facts.get((account, r, "explorer_ready")) is False]
    if regions:
        scan.add_gap(
            Gap(
                account,
                regions[0] if len(regions) == 1 else "multiple",
                "Untagged resources in services this tool does not list one by one",
                "not set up",
                "AWS Resource Explorer is not set up in "
                f"{', '.join(regions)}. The scan does not turn it on, because that would change the account.",
            )
        )
