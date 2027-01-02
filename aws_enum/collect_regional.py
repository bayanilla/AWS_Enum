"""Collectors that run once per region. Each one lists one kind of thing and records what it sees."""

from __future__ import annotations

import re

from . import network_path, policy
from .context import Context, tag_map, text
from .model import Asset

REGIONAL: dict[str, object] = {}


def collector(service: str, label: str):
    def register(function):
        REGIONAL[label] = function
        function.service = service
        return function

    return register


def _inbound_rules(group: dict) -> list[dict]:
    """Every rule that lets traffic in, one entry for each source."""
    rules = []
    for permission in group.get("IpPermissions", []):
        sources = [(r["CidrIp"], r) for r in permission.get("IpRanges", [])]
        sources += [(r["CidrIpv6"], r) for r in permission.get("Ipv6Ranges", [])]
        sources += [(r["PrefixListId"], r) for r in permission.get("PrefixListIds", [])]
        sources += [
            (r.get("GroupId") or r.get("GroupName", ""), r) for r in permission.get("UserIdGroupPairs", [])
        ]
        for source, r in sources:
            owner = r.get("UserId")
            rules.append(
                {
                    "protocol": permission["IpProtocol"],
                    "from": permission.get("FromPort"),
                    "to": permission.get("ToPort"),
                    "source": source,
                    "account": owner if owner != group.get("OwnerId") else None,
                    "description": r.get("Description") or "",
                }
            )
    return rules


def _instance_addresses(instance: dict) -> dict:
    """Every address of an instance, primary first, and the same per network interface.

    Which public address is an Elastic IP is marked after the scan, from the Elastic IPs collector.
    """
    interfaces = []
    for n in sorted(
        instance.get("NetworkInterfaces", []), key=lambda n: (n.get("Attachment") or {}).get("DeviceIndex", 0)
    ):
        private, public = [], []
        for a in sorted(n.get("PrivateIpAddresses", []), key=lambda a: not a.get("Primary")):
            private.append(a["PrivateIpAddress"])
            if (a.get("Association") or {}).get("PublicIp"):
                public.append(a["Association"]["PublicIp"])
        interfaces.append(
            {
                "id": n.get("NetworkInterfaceId"),
                "private_ips": private,
                "public_ips": public,
                "ipv6": [a["Ipv6Address"] for a in n.get("Ipv6Addresses", [])],
            }
        )
    return {
        "private_ips": [ip for n in interfaces for ip in n["private_ips"]],
        "public_ips": [ip for n in interfaces for ip in n["public_ips"]],
        "ipv6": [ip for n in interfaces for ip in n["ipv6"]],
        "network_interfaces": interfaces,
    }


@collector("ec2", "EC2 instances")
def instances(ctx: Context):
    for reservation in ctx.pages(ctx.client("ec2"), "describe_instances", "Reservations"):
        for i in reservation["Instances"]:
            ctx.asset(
                "ec2",
                "instance",
                i["InstanceId"],
                arn=ctx.arn("ec2", f"instance/{i['InstanceId']}"),
                tags=i.get("Tags"),
                state=i["State"]["Name"],
                created=i.get("LaunchTime"),
                details={
                    "instance_type": i.get("InstanceType"),
                    "platform": i.get("PlatformDetails") or i.get("Platform"),
                    "image": i.get("ImageId"),
                    "vpc": i.get("VpcId"),
                    "subnet": i.get("SubnetId"),
                    **_instance_addresses(i),
                    "public_dns": i.get("PublicDnsName"),
                    "security_groups": [g["GroupId"] for g in i.get("SecurityGroups", [])],
                    "instance_profile": (i.get("IamInstanceProfile") or {}).get("Arn"),
                    "metadata_v2_required": (i.get("MetadataOptions") or {}).get("HttpTokens") == "required",
                    "key_pair": i.get("KeyName"),
                },
            )
    ctx.fact("instances_read", True)


@collector("ec2", "Network interfaces")
def interfaces(ctx: Context):
    used_vpcs = set()
    for n in ctx.pages(ctx.client("ec2"), "describe_network_interfaces", "NetworkInterfaces"):
        used_vpcs.add(n.get("VpcId"))
        addresses = n.get("PrivateIpAddresses", [])
        public_ips = {(a.get("Association") or {}).get("PublicIp") for a in addresses}
        public_ips.add((n.get("Association") or {}).get("PublicIp"))
        ctx.asset(
            "ec2",
            "network interface",
            n["NetworkInterfaceId"],
            arn=ctx.arn("ec2", f"network-interface/{n['NetworkInterfaceId']}"),
            tags=n.get("TagSet"),
            name=n.get("Description"),
            state=n.get("Status"),
            details={
                "kind": n.get("InterfaceType"),
                "attached_to": (n.get("Attachment") or {}).get("InstanceId"),
                "private_ips": sorted({a["PrivateIpAddress"] for a in addresses}),
                "public_ips": sorted(filter(None, public_ips)),
                "ipv6": [a["Ipv6Address"] for a in n.get("Ipv6Addresses", [])],
                "security_groups": [g["GroupId"] for g in n.get("Groups", [])],
                "vpc": n.get("VpcId"),
                "subnet": n.get("SubnetId"),
            },
        )
    ctx.fact("used_vpcs", used_vpcs)


@collector("ec2", "Security groups")
def security_groups(ctx: Context):
    for g in ctx.pages(ctx.client("ec2"), "describe_security_groups", "SecurityGroups"):
        ctx.asset(
            "ec2",
            "security group",
            g["GroupId"],
            arn=ctx.arn("ec2", f"security-group/{g['GroupId']}"),
            tags=g.get("Tags"),
            name=g.get("GroupName"),
            details={
                "description": g.get("Description"),
                "vpc": g.get("VpcId"),
            },
        ).details["inbound_rules"] = _inbound_rules(g)  # kept when empty, which also means something
    ctx.fact("security_groups_read", True)


@collector("ec2", "VPCs and subnets")
def networks(ctx: Context):
    ec2 = ctx.client("ec2")
    for v in ctx.pages(ec2, "describe_vpcs", "Vpcs"):
        ctx.asset(
            "ec2",
            "vpc",
            v["VpcId"],
            arn=ctx.arn("ec2", f"vpc/{v['VpcId']}"),
            tags=v.get("Tags"),
            state=v.get("State"),
            details={"cidr": v.get("CidrBlock"), "default": v.get("IsDefault")},
        )
    for s in ctx.pages(ec2, "describe_subnets", "Subnets"):
        ctx.asset(
            "ec2",
            "subnet",
            s["SubnetId"],
            arn=ctx.arn("ec2", f"subnet/{s['SubnetId']}"),
            tags=s.get("Tags"),
            state=s.get("State"),
            details={
                "cidr": s.get("CidrBlock"),
                "vpc": s.get("VpcId"),
                "zone": s.get("AvailabilityZone"),
                "assigns_public_ip": s.get("MapPublicIpOnLaunch"),
            },
        )


@collector("ec2", "Route tables")
def route_tables(ctx: Context):
    found = ctx.pages(ctx.client("ec2"), "describe_route_tables", "RouteTables")
    ctx.fact("route_tables", [network_path.route_table(t) for t in found])


@collector("ec2", "Network ACLs")
def network_acls(ctx: Context):
    found = ctx.pages(ctx.client("ec2"), "describe_network_acls", "NetworkAcls")
    ctx.fact("network_acls", [network_path.network_acl(a) for a in found])


@collector("ec2", "VPC flow logs")
def flow_logs(ctx: Context):
    traffic, failing = {}, {}
    for f in ctx.pages(ctx.client("ec2"), "describe_flow_logs", "FlowLogs"):
        if f.get("FlowLogStatus") != "ACTIVE":
            continue
        if f.get("DeliverLogsStatus") == "FAILED":
            failing[f["ResourceId"]] = f.get("DeliverLogsErrorMessage") or "no reason given"
            continue
        kind = f.get("TrafficType") or "ALL"
        traffic.setdefault(f["ResourceId"], set()).update(("ACCEPT", "REJECT") if kind == "ALL" else (kind,))
    ctx.fact("flow_logs", traffic)
    ctx.fact("flow_logs_failing", failing)


@collector("ec2", "Elastic IPs")
def addresses(ctx: Context):
    for a in ctx.client("ec2").describe_addresses()["Addresses"]:
        allocation = a.get("AllocationId") or a["PublicIp"]
        ctx.asset(
            "ec2",
            "elastic ip",
            allocation,
            arn=ctx.arn("ec2", f"elastic-ip/{allocation}"),
            tags=a.get("Tags"),
            name=a["PublicIp"],
            state="in use" if a.get("AssociationId") or a.get("InstanceId") else "unused",
            details={
                "public_ip": a["PublicIp"],
                "attached_to": a.get("InstanceId") or a.get("NetworkInterfaceId"),
            },
        )


@collector("ec2", "EBS volumes")
def volumes(ctx: Context):
    for v in ctx.pages(ctx.client("ec2"), "describe_volumes", "Volumes"):
        ctx.asset(
            "ec2",
            "volume",
            v["VolumeId"],
            arn=ctx.arn("ec2", f"volume/{v['VolumeId']}"),
            tags=v.get("Tags"),
            state=v.get("State"),
            created=v.get("CreateTime"),
            details={
                "size_gb": v.get("Size"),
                "encrypted": v.get("Encrypted"),
                "attached_to": [a.get("InstanceId") for a in v.get("Attachments", [])],
            },
        )


@collector("ec2", "EBS snapshots")
def snapshots(ctx: Context):
    ec2 = ctx.client("ec2")
    for s in ctx.pages(ec2, "describe_snapshots", "Snapshots", OwnerIds=["self"]):
        ctx.asset(
            "ec2",
            "snapshot",
            s["SnapshotId"],
            arn=ctx.arn("ec2", f"snapshot/{s['SnapshotId']}", account=""),
            tags=s.get("Tags"),
            state=s.get("State"),
            created=s.get("StartTime"),
            details={
                "volume": s.get("VolumeId"),
                "size_gb": s.get("VolumeSize"),
                "encrypted": s.get("Encrypted"),
                "description": s.get("Description"),
            },
        )
    shared = ctx.pages(ec2, "describe_snapshots", "Snapshots", OwnerIds=["self"], RestorableByUserIds=["all"])
    for s in shared:
        asset = ctx.scan.assets.get(ctx.arn("ec2", f"snapshot/{s['SnapshotId']}", account=""))
        if asset:
            asset.public = True
            ctx.finding(
                "critical",
                "exposure",
                "EBS snapshot is public",
                "Any AWS account can copy this disk and read everything on it.",
                "Make the snapshot private, then treat any data or keys on it as disclosed.",
                asset,
            )


@collector("ec2", "Machine images")
def images(ctx: Context):
    for i in ctx.pages(ctx.client("ec2"), "describe_images", "Images", Owners=["self"]):
        asset = ctx.asset(
            "ec2",
            "image",
            i["ImageId"],
            arn=ctx.arn("ec2", f"image/{i['ImageId']}", account=""),
            tags=i.get("Tags"),
            name=i.get("Name"),
            state=i.get("State"),
            created=i.get("CreationDate"),
            public=i.get("Public"),
            details={"platform": i.get("PlatformDetails")},
        )
        if asset.public:
            ctx.finding(
                "high",
                "exposure",
                "Machine image is public",
                "Any AWS account can launch this image and read its contents.",
                "Make the image private unless it is published on purpose.",
                asset,
            )


# What listeners that are not plain TCP use. HTTP, HTTPS and TLS all run over TCP.
_TRANSPORTS = {"UDP": ("UDP",), "QUIC": ("UDP",), "TCP_UDP": ("TCP", "UDP"), "TCP_QUIC": ("TCP", "UDP")}


@collector("elbv2", "Load balancers")
def load_balancers(ctx: Context):
    client = ctx.client("elbv2")
    for lb in ctx.pages(client, "describe_load_balancers", "LoadBalancers"):
        arn = lb["LoadBalancerArn"]

        def listeners(arn=arn):
            return list(ctx.pages(client, "describe_listeners", "Listeners", LoadBalancerArn=arn))

        ok, found = ctx.attempt("Load balancer listeners", listeners)
        ctx.asset(
            "elasticloadbalancing",
            "load balancer",
            lb["LoadBalancerName"],
            arn=arn,
            state=(lb.get("State") or {}).get("Code"),
            created=lb.get("CreatedTime"),
            details={
                "kind": lb.get("Type"),
                "scheme": lb.get("Scheme"),
                "dns": lb.get("DNSName"),
                "vpc": lb.get("VpcId"),
                "subnets": [z["SubnetId"] for z in lb.get("AvailabilityZones", []) if z.get("SubnetId")],
                "security_groups": lb.get("SecurityGroups"),
                "ports": sorted({li["Port"] for li in found if li.get("Port")}) if ok else "unknown",
                "listeners": sorted(
                    {
                        f"{transport} {li['Port']}"
                        for li in found or []
                        if li.get("Port")
                        for transport in _TRANSPORTS.get(li.get("Protocol"), ("TCP",))
                    }
                ),
            },
        )
    ctx.fact("load_balancers_read", True)


@collector("elb", "Classic load balancers")
def classic_load_balancers(ctx: Context):
    for lb in ctx.pages(ctx.client("elb"), "describe_load_balancers", "LoadBalancerDescriptions"):
        name = lb["LoadBalancerName"]
        ctx.asset(
            "elasticloadbalancing",
            "load balancer",
            name,
            arn=ctx.arn("elasticloadbalancing", f"loadbalancer/{name}"),
            created=lb.get("CreatedTime"),
            details={
                "kind": "classic",
                "scheme": lb.get("Scheme"),
                "dns": lb.get("DNSName"),
                "vpc": lb.get("VPCId"),
                "subnets": lb.get("Subnets"),
                "security_groups": lb.get("SecurityGroups"),
                "ports": sorted({li["Listener"]["LoadBalancerPort"] for li in lb["ListenerDescriptions"]}),
                "listeners": sorted(
                    {f"TCP {li['Listener']['LoadBalancerPort']}" for li in lb["ListenerDescriptions"]}
                ),
                "instances": [i["InstanceId"] for i in lb.get("Instances", [])],
            },
        )
    ctx.fact("classic_load_balancers_read", True)


@collector("autoscaling", "Auto Scaling groups")
def auto_scaling(ctx: Context):
    for g in ctx.pages(ctx.client("autoscaling"), "describe_auto_scaling_groups", "AutoScalingGroups"):
        ctx.asset(
            "autoscaling",
            "auto scaling group",
            g["AutoScalingGroupName"],
            arn=g.get("AutoScalingGroupARN"),
            tags=g.get("Tags"),
            created=g.get("CreatedTime"),
            details={
                "size": f"{len(g.get('Instances', []))} running, {g['MinSize']} to {g['MaxSize']} allowed",
                "instances": [i["InstanceId"] for i in g.get("Instances", [])],
            },
        )


def _database_subnets(database: dict) -> list[str]:
    """The subnets it can be in: those of its subnet group that are in its own zones, or all if none match."""
    subnets = (database.get("DBSubnetGroup") or {}).get("Subnets") or []
    zones = {database.get("AvailabilityZone"), database.get("SecondaryAvailabilityZone")}
    near = [s for s in subnets if (s.get("SubnetAvailabilityZone") or {}).get("Name") in zones]
    return sorted(s["SubnetIdentifier"] for s in near or subnets)


@collector("rds", "Databases")
def databases(ctx: Context):
    rds = ctx.client("rds")
    for d in ctx.pages(rds, "describe_db_instances", "DBInstances"):
        endpoint = d.get("Endpoint") or {}
        ctx.asset(
            "rds",
            "database",
            d["DBInstanceIdentifier"],
            arn=d.get("DBInstanceArn"),
            tags=d.get("TagList"),
            state=d.get("DBInstanceStatus"),
            created=d.get("InstanceCreateTime"),
            details={
                "engine": f"{d.get('Engine')} {d.get('EngineVersion', '')}".strip(),
                "endpoint": endpoint.get("Address"),
                "ports": [endpoint["Port"]] if endpoint.get("Port") else [],
                "publicly_accessible": d.get("PubliclyAccessible"),
                "encrypted": d.get("StorageEncrypted"),
                "cluster": d.get("DBClusterIdentifier"),
                "vpc": (d.get("DBSubnetGroup") or {}).get("VpcId"),
                "subnets": _database_subnets(d),
                "security_groups": [g["VpcSecurityGroupId"] for g in d.get("VpcSecurityGroups", [])],
            },
        )
    ctx.fact("databases_read", True)
    for c in ctx.pages(rds, "describe_db_clusters", "DBClusters"):
        ctx.asset(
            "rds",
            "database cluster",
            c["DBClusterIdentifier"],
            arn=c.get("DBClusterArn"),
            tags=c.get("TagList"),
            state=c.get("Status"),
            created=c.get("ClusterCreateTime"),
            details={
                "engine": f"{c.get('Engine')} {c.get('EngineVersion', '')}".strip(),
                "endpoint": c.get("Endpoint"),
                "encrypted": c.get("StorageEncrypted"),
                "members": [m["DBInstanceIdentifier"] for m in c.get("DBClusterMembers", [])],
            },
        )


@collector("rds", "Database snapshots")
def database_snapshots(ctx: Context):
    rds = ctx.client("rds")
    for prefix, arg in (("DBSnapshot", "db_snapshot"), ("DBClusterSnapshot", "db_cluster_snapshot")):
        for s in ctx.pages(rds, f"describe_{arg}s", f"{prefix}s", SnapshotType="manual"):
            id_ = s[f"{prefix}Identifier"]
            asset = ctx.asset(
                "rds",
                "database snapshot",
                id_,
                arn=s.get(f"{prefix}Arn"),
                tags=s.get("TagList"),
                state=s.get("Status"),
                created=s.get("SnapshotCreateTime"),
                details={
                    "database": s.get("DBInstanceIdentifier") or s.get("DBClusterIdentifier"),
                    "engine": s.get("Engine"),
                    "encrypted": s.get("Encrypted", s.get("StorageEncrypted")),
                },
            )
            describe = getattr(rds, f"describe_{arg}_attributes")
            _, result = ctx.attempt(
                "Database snapshot sharing",
                lambda describe=describe, prefix=prefix, id_=id_: describe(**{f"{prefix}Identifier": id_}),
            )
            attributes = ((result or {}).get(f"{prefix}AttributesResult") or {}).get(
                f"{prefix}Attributes", []
            )
            shared = {v for a in attributes if a["AttributeName"] == "restore" for v in a["AttributeValues"]}
            if "all" in shared:
                asset.public = True
                ctx.finding(
                    "critical",
                    "exposure",
                    "Database snapshot is public",
                    "Any AWS account can restore this snapshot and read the whole database.",
                    "Make the snapshot private, then treat the data in it as disclosed.",
                    asset,
                )
            ctx.report_sharing(asset, shared - {"all"})


@collector("redshift", "Redshift clusters")
def redshift(ctx: Context):
    for c in ctx.pages(ctx.client("redshift"), "describe_clusters", "Clusters"):
        endpoint = c.get("Endpoint") or {}
        ctx.asset(
            "redshift",
            "data warehouse",
            c["ClusterIdentifier"],
            arn=ctx.arn("redshift", f"cluster:{c['ClusterIdentifier']}"),
            tags=c.get("Tags"),
            state=c.get("ClusterStatus"),
            created=c.get("ClusterCreateTime"),
            details={
                "endpoint": endpoint.get("Address"),
                "ports": [endpoint["Port"]] if endpoint.get("Port") else [],
                "publicly_accessible": c.get("PubliclyAccessible"),
                "vpc": c.get("VpcId"),
                "private_ips": [
                    n["PrivateIPAddress"] for n in c.get("ClusterNodes", []) if n.get("PrivateIPAddress")
                ],
                "encrypted": c.get("Encrypted"),
                "security_groups": [g["VpcSecurityGroupId"] for g in c.get("VpcSecurityGroups", [])],
            },
        )


@collector("dynamodb", "DynamoDB tables")
def dynamodb(ctx: Context):
    for name in ctx.pages(ctx.client("dynamodb"), "list_tables", "TableNames"):
        ctx.asset("dynamodb", "table", name, arn=ctx.arn("dynamodb", f"table/{name}"))


@collector("elasticache", "ElastiCache clusters")
def elasticache(ctx: Context):
    for c in ctx.pages(ctx.client("elasticache"), "describe_cache_clusters", "CacheClusters"):
        ctx.asset(
            "elasticache",
            "cache",
            c["CacheClusterId"],
            arn=c.get("ARN"),
            state=c.get("CacheClusterStatus"),
            created=c.get("CacheClusterCreateTime"),
            details={
                "engine": f"{c.get('Engine')} {c.get('EngineVersion', '')}".strip(),
                "security_groups": [g["SecurityGroupId"] for g in c.get("SecurityGroups", [])],
            },
        )


@collector("opensearch", "OpenSearch domains")
def opensearch(ctx: Context):
    client = ctx.client("opensearch")
    names = [d["DomainName"] for d in client.list_domain_names().get("DomainNames", [])]
    for start in range(0, len(names), 5):  # the API describes five at a time
        for d in client.describe_domains(DomainNames=names[start : start + 5])["DomainStatusList"]:
            in_vpc = bool((d.get("VPCOptions") or {}).get("VPCId"))
            asset = ctx.asset(
                "es",
                "search domain",
                d["DomainName"],
                arn=d.get("ARN"),
                details={
                    "engine": d.get("EngineVersion"),
                    "endpoint": d.get("Endpoint") or (d.get("Endpoints") or {}).get("vpc"),
                    "in_vpc": in_vpc,
                    "security_groups": (d.get("VPCOptions") or {}).get("SecurityGroupIds"),
                },
            )
            if not in_vpc:
                ctx.check_policy(asset, d.get("AccessPolicies"), "critical")


@collector("efs", "EFS file systems")
def efs(ctx: Context):
    for f in ctx.pages(ctx.client("efs"), "describe_file_systems", "FileSystems"):
        ctx.asset(
            "elasticfilesystem",
            "file system",
            f["FileSystemId"],
            arn=f.get("FileSystemArn"),
            name=f.get("Name"),
            tags=f.get("Tags"),
            state=f.get("LifeCycleState"),
            created=f.get("CreationTime"),
            details={"encrypted": f.get("Encrypted")},
        )


@collector("lambda", "Lambda functions")
def functions(ctx: Context):
    client = ctx.client("lambda")
    for f in ctx.pages(client, "list_functions", "Functions"):
        name = f["FunctionName"]
        urls_ok, urls = ctx.attempt(
            "Lambda function URLs",
            lambda name=name: list(
                ctx.pages(client, "list_function_url_configs", "FunctionUrlConfigs", FunctionName=name)
            ),
        )
        # An address can belong to an alias, which has a policy of its own. Its ARN ends in the alias name.
        aliases = {u.get("FunctionArn", "").split(":", 7)[-1] for u in urls or [] if _has_alias(u)}
        statements, policies_ok = [], True
        for alias in [None, *sorted(aliases)]:
            which = {"Qualifier": alias} if alias else {}
            ok, found = ctx.attempt(
                "Lambda function policies",
                lambda name=name, which=which: client.get_policy(FunctionName=name, **which),
                absent=("ResourceNotFoundException",),
            )
            policies_ok = policies_ok and ok
            statements += policy.as_list(policy.parse((found or {}).get("Policy")).get("Statement"))
        asset = ctx.asset(
            "lambda",
            "function",
            name,
            arn=f.get("FunctionArn"),
            created=f.get("LastModified"),
            details={
                "runtime": f.get("Runtime"),
                "role": f.get("Role"),
                "vpc": (f.get("VpcConfig") or {}).get("VpcId"),
                "security_groups": (f.get("VpcConfig") or {}).get("SecurityGroupIds"),
                "urls": [f"{u['FunctionUrl']} ({u['AuthType']})" for u in urls] if urls_ok else "unknown",
                # Names only. Values often hold secrets, so they are dropped here and never stored.
                "environment_variable_names": sorted((f.get("Environment") or {}).get("Variables") or {}),
            },
        )
        ctx.check_policy(asset, {"Statement": statements}, known=urls_ok and policies_ok)


def _has_alias(url: dict) -> bool:
    return url.get("FunctionArn", "").count(":") == 7


@collector("ecs", "ECS clusters and services")
def ecs(ctx: Context):
    client = ctx.client("ecs")
    for cluster in ctx.pages(client, "list_clusters", "clusterArns"):
        ctx.asset("ecs", "container cluster", cluster.split("/")[-1], arn=cluster)
        services = list(ctx.pages(client, "list_services", "serviceArns", cluster=cluster))
        for start in range(0, len(services), 10):  # the API describes ten at a time
            found = client.describe_services(cluster=cluster, services=services[start : start + 10])[
                "services"
            ]
            for s in found:
                network = (s.get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}
                ctx.asset(
                    "ecs",
                    "container service",
                    s["serviceName"],
                    arn=s["serviceArn"],
                    state=s.get("status"),
                    created=s.get("createdAt"),
                    details={
                        "cluster": cluster.split("/")[-1],
                        "launch_type": s.get("launchType"),
                        "running": s.get("runningCount"),
                        "task_definition": s.get("taskDefinition"),
                        "assigns_public_ip": network.get("assignPublicIp") == "ENABLED",
                        "security_groups": network.get("securityGroups"),
                    },
                )


@collector("eks", "EKS clusters")
def eks(ctx: Context):
    client = ctx.client("eks")
    for name in ctx.pages(client, "list_clusters", "clusters"):
        ok, result = ctx.attempt("EKS cluster details", lambda name=name: client.describe_cluster(name=name))
        if not ok:
            asset = ctx.asset("eks", "kubernetes cluster", name, arn=ctx.arn("eks", f"cluster/{name}"))
            asset.public = None
            continue
        c = result["cluster"]
        network = c.get("resourcesVpcConfig") or {}
        cidrs = network.get("publicAccessCidrs") or []
        logging = (c.get("logging") or {}).get("clusterLogging") or []
        log_types = sorted({t for entry in logging if entry.get("enabled") for t in entry.get("types", [])})
        reachable = bool(network.get("endpointPublicAccess"))
        open_api = reachable and policy.covers_internet(cidrs)
        huge = sorted(filter(policy.is_huge_cidr, cidrs)) if reachable and not open_api else []
        asset = ctx.asset(
            "eks",
            "kubernetes cluster",
            name,
            arn=c.get("arn"),
            tags=c.get("tags"),
            state=c.get("status"),
            created=c.get("createdAt"),
            public=open_api or bool(huge),
            details={
                "version": c.get("version"),
                "endpoint": c.get("endpoint"),
                "public_endpoint": network.get("endpointPublicAccess"),
                "public_access_from": cidrs,
                "control_plane_logs": log_types,
                "vpc": network.get("vpcId"),
                "security_groups": sorted(
                    filter(
                        None, {*network.get("securityGroupIds", []), network.get("clusterSecurityGroupId")}
                    )
                ),
            },
        )
        if open_api:
            ctx.finding(
                "medium",
                "exposure",
                "Kubernetes API is reachable from the internet",
                "The cluster endpoint accepts connections from any address. Sign-in is still required.",
                "Turn on the private endpoint, so that nodes keep working. Then limit the public endpoint to known "
                "addresses, or turn it off.",
                asset,
            )
        if huge:
            ctx.finding(
                "medium",
                "exposure",
                "Kubernetes API is open to a very wide range of addresses",
                f"Not the whole internet, but {', '.join(huge)} can reach it. Sign-in is still required.",
                "Turn on the private endpoint, so that nodes keep working. Then limit the public endpoint to known "
                "addresses, or turn it off.",
                asset,
            )
        if "audit" not in log_types:
            ctx.finding(
                "medium",
                "visibility",
                "Kubernetes audit logs are off",
                "There is no record of who did what inside this cluster.",
                "Turn on the audit log type in the cluster's control plane logging.",
                asset,
            )


@collector("ecr", "Container registries")
def ecr(ctx: Context):
    client = ctx.client("ecr")
    for r in ctx.pages(client, "describe_repositories", "repositories"):
        asset = ctx.asset(
            "ecr",
            "container repository",
            r["repositoryName"],
            arn=r.get("repositoryArn"),
            created=r.get("createdAt"),
            details={"uri": r.get("repositoryUri")},
        )
        ok, result = ctx.attempt(
            "Container repository policies",
            lambda name=r["repositoryName"]: client.get_repository_policy(repositoryName=name),
            absent=("RepositoryPolicyNotFoundException",),
        )
        ctx.check_policy(asset, (result or {}).get("policyText"), known=ok)


@collector("apigateway", "REST APIs")
def rest_apis(ctx: Context):
    for a in ctx.pages(ctx.client("apigateway"), "get_rest_apis", "items"):
        kinds = (a.get("endpointConfiguration") or {}).get("types") or []
        ctx.asset(
            "apigateway",
            "api",
            a["id"],
            arn=ctx.arn("apigateway", f"/restapis/{a['id']}", account=""),
            name=a.get("name"),
            tags=a.get("tags"),
            created=a.get("createdDate"),
            public="PRIVATE" not in kinds and not a.get("disableExecuteApiEndpoint"),
            details={
                "kind": "REST",
                "endpoint_types": kinds,
                "host": f"{a['id']}.execute-api.{ctx.region}.amazonaws.com",
            },
        )


@collector("apigatewayv2", "HTTP and WebSocket APIs")
def http_apis(ctx: Context):
    for a in ctx.pages(ctx.client("apigatewayv2"), "get_apis", "Items"):
        ctx.asset(
            "apigateway",
            "api",
            a["ApiId"],
            arn=ctx.arn("apigateway", f"/apis/{a['ApiId']}", account=""),
            name=a.get("Name"),
            tags=a.get("Tags"),
            created=a.get("CreatedDate"),
            public=not a.get("DisableExecuteApiEndpoint"),
            details={"kind": a.get("ProtocolType"), "host": a.get("ApiEndpoint")},
        )


@collector("sqs", "SQS queues")
def queues(ctx: Context):
    client = ctx.client("sqs")
    # Without a page size, SQS returns the first 1,000 queues and does not say that there are more.
    for url in ctx.pages(client, "list_queues", "QueueUrls", PaginationConfig={"PageSize": 1000}):
        name = url.rsplit("/", 1)[-1]
        asset = ctx.asset("sqs", "queue", name, arn=ctx.arn("sqs", name), details={"url": url})
        ok, result = ctx.attempt(
            "SQS queue policies",
            lambda url=url: client.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]),
        )
        ctx.check_policy(asset, ((result or {}).get("Attributes") or {}).get("Policy"), known=ok)


@collector("sns", "SNS topics")
def topics(ctx: Context):
    client = ctx.client("sns")
    for t in ctx.pages(client, "list_topics", "Topics"):
        arn = t["TopicArn"]
        asset = ctx.asset("sns", "topic", arn.split(":")[-1], arn=arn)
        ok, result = ctx.attempt(
            "SNS topic policies", lambda arn=arn: client.get_topic_attributes(TopicArn=arn)
        )
        ctx.check_policy(asset, ((result or {}).get("Attributes") or {}).get("Policy"), known=ok)


@collector("secretsmanager", "Secrets")
def secrets(ctx: Context):
    client = ctx.client("secretsmanager")
    for s in ctx.pages(client, "list_secrets", "SecretList"):
        asset = ctx.asset(
            "secretsmanager",
            "secret",
            s["Name"],
            arn=s["ARN"],
            tags=s.get("Tags"),
            created=s.get("CreatedDate"),
            details={
                "rotation": s.get("RotationEnabled", False),
                "last_changed": text(s.get("LastChangedDate")),
                "last_used": text(s.get("LastAccessedDate")),
            },
        )
        ok, result = ctx.attempt(
            "Secret policies", lambda arn=s["ARN"]: client.get_resource_policy(SecretId=arn)
        )
        ctx.check_policy(asset, (result or {}).get("ResourcePolicy"), "critical", known=ok)


@collector("kms", "Encryption keys")
def keys(ctx: Context):
    client = ctx.client("kms")
    aws_managed = set()
    ctx.fact("aws_managed_keys", aws_managed)
    for k in ctx.pages(client, "list_keys", "Keys"):
        ok, result = ctx.attempt("KMS key details", lambda id_=k["KeyId"]: client.describe_key(KeyId=id_))
        if not ok:
            ctx.asset("kms", "key", k["KeyId"], arn=k["KeyArn"]).public = None
            continue
        meta = result["KeyMetadata"]
        if meta.get("KeyManager") == "AWS":
            aws_managed.add(k["KeyArn"])
            continue  # created and managed by AWS services, nothing for an analyst to act on
        asset = ctx.asset(
            "kms",
            "key",
            k["KeyId"],
            arn=k["KeyArn"],
            name=meta.get("Description"),
            state=meta.get("KeyState"),
            created=meta.get("CreationDate"),
            details={"usage": meta.get("KeyUsage"), "origin": meta.get("Origin")},
        )
        ok, result = ctx.attempt(
            "KMS key policies",
            lambda id_=k["KeyId"]: client.get_key_policy(KeyId=id_, PolicyName="default"),
        )
        ctx.check_policy(asset, (result or {}).get("Policy"), known=ok)


@collector("acm", "Certificates")
def certificates(ctx: Context):
    for c in _every_certificate(ctx, ctx.client("acm")):
        ctx.asset(
            "acm",
            "certificate",
            c["CertificateArn"].split("/")[-1],
            arn=c["CertificateArn"],
            name=c.get("DomainName"),
            state=c.get("Status"),
            created=c.get("CreatedAt"),
            details={
                "expires": text(c.get("NotAfter")),
                "in_use": c.get("InUse"),
                "other_names": c.get("SubjectAlternativeNameSummaries"),
            },
        )


def _every_certificate(ctx: Context, client):
    """ACM lists only RSA 2048 certificates from the usual sources unless it is asked for the rest by name.

    The names come from boto3, so that they match the installed version.
    """
    model = client.meta.service_model
    accepted = model.operation_model("ListCertificates").input_shape.members
    wanted = {"Includes": {"keyTypes": model.shape_for("KeyAlgorithm").enum}}
    if "CertificateKeyPairOrigins" in accepted:
        wanted["CertificateKeyPairOrigins"] = accepted["CertificateKeyPairOrigins"].member.enum
    yield from ctx.pages(client, "list_certificates", "CertificateSummaryList", **wanted)
    if "RootHierarchyTypes" in accepted:  # asking for these leaves out all others, so it takes a second list
        wanted["RootHierarchyTypes"] = accepted["RootHierarchyTypes"].member.enum
        _, found = ctx.attempt(
            "Certificates under Amazon's newer roots",
            lambda: list(ctx.pages(client, "list_certificates", "CertificateSummaryList", **wanted)),
        )
        yield from found or []


@collector("cloudformation", "CloudFormation stacks")
def stacks(ctx: Context):
    for s in ctx.pages(ctx.client("cloudformation"), "describe_stacks", "Stacks"):
        ctx.asset(
            "cloudformation",
            "stack",
            s["StackName"],
            arn=s.get("StackId"),
            tags=s.get("Tags"),
            state=s.get("StackStatus"),
            created=s.get("CreationTime"),
            details={"description": s.get("Description")},
        )


@collector("logs", "Log groups")
def log_groups(ctx: Context):
    for g in ctx.pages(ctx.client("logs"), "describe_log_groups", "logGroups"):
        ctx.asset(
            "logs",
            "log group",
            g["logGroupName"],
            arn=g.get("arn", "").removesuffix(":*"),
            details={
                "retention_days": g.get("retentionInDays") or "never expires",
                "stored_bytes": g.get("storedBytes"),
            },
        )


# Incident response data sources. Each records a Check under its own label. When one of these collectors
# fails, the scanner records "unknown", so a refusal never reads as "off".

SOURCES = ("CloudTrail", "GuardDuty", "Config", "Security Hub", "Access Analyzer")


@collector("cloudtrail", "CloudTrail")
def cloudtrail(ctx: Context):
    client = ctx.client("cloudtrail")
    best, note = "off", "No trail is recording management events here."
    rank = ("off", "unknown", "partial", "failing", "on")

    def better(status: str) -> bool:
        return rank.index(status) > rank.index(best)

    for trail in client.describe_trails(includeShadowTrails=True)["trailList"]:
        arn, name, home = trail["TrailARN"], trail["Name"], trail.get("HomeRegion")
        owned = f":{ctx.account}:" in arn
        if home == ctx.region and owned:
            asset = ctx.asset(
                "cloudtrail",
                "trail",
                name,
                arn=arn,
                details={
                    "bucket": trail.get("S3BucketName"),
                    "log_group": trail.get("CloudWatchLogsLogGroupArn"),
                    "all_regions": trail.get("IsMultiRegionTrail"),
                    "organization": trail.get("IsOrganizationTrail"),
                    "log_file_validation": trail.get("LogFileValidationEnabled"),
                },
            )
            if not trail.get("LogFileValidationEnabled"):
                ctx.finding(
                    "low",
                    "visibility",
                    "Trail log files are not tamper-evident",
                    "Log file validation is off, so you cannot prove that logs were not changed.",
                    "Turn on log file validation for the trail.",
                    asset,
                )
        # A trail seen from another region is a copy, so ask the region it lives in.
        owner = client if home in (None, ctx.region) else ctx.client("cloudtrail", home)
        ok, status = ctx.attempt(
            "CloudTrail status", lambda arn=arn, owner=owner: owner.get_trail_status(Name=arn)
        )
        if not ok:
            if better("unknown"):
                best, note = "unknown", f"Could not read the status of trail {name}."
            continue
        if not status.get("IsLogging"):
            continue
        ok, selectors = ctx.attempt(
            "CloudTrail event selectors",
            lambda arn=arn, owner=owner: owner.get_event_selectors(TrailName=arn),
        )
        coverage = _management_events(selectors) if ok else "unknown"
        where = f"{name} writes to {trail.get('S3BucketName')}"
        problems = [
            f"{place}: {status[key]}"
            for place, key in (
                ("S3", "LatestDeliveryError"),
                ("CloudWatch Logs", "LatestCloudWatchLogsDeliveryError"),
            )
            if status.get(key)
        ]
        if problems and coverage != "none":
            if better("failing"):
                best, note = (
                    "failing",
                    f"{name} is on, but AWS reports delivery errors. {'. '.join(problems)}.",
                )
            continue
        if coverage == "all":
            best, note = "on", where
            break
        if coverage == "unknown" and better("unknown"):
            best, note = "unknown", f"{where}, but the scan could not read which events it records."
        elif coverage == "some" and better("partial"):
            best, note = "partial", f"{name} records only some management events."
    _check_delivery(ctx, "CloudTrail", best, note)


def _check_delivery(ctx: Context, source: str, status: str, note: str) -> None:
    """Record a check. A source that is on but whose logs do not arrive is only partly on."""
    failing = status == "failing"
    ctx.check(source, "partial" if failing else status, note, failing=failing)


def _management_events(selectors) -> str:
    """Whether a trail records all, some or none of the management events."""
    if not selectors.get("EventSelectors") and not selectors.get("AdvancedEventSelectors"):
        return "all"  # a trail that was never customised records every management event
    result = "none"
    for s in selectors.get("EventSelectors") or []:
        if s.get("IncludeManagementEvents", True):
            if s.get("ReadWriteType", "All") == "All":
                return "all"
            result = "some"
    for s in selectors.get("AdvancedEventSelectors") or []:
        fields = {f["Field"]: f for f in s.get("FieldSelectors", [])}
        if "Management" in (fields.get("eventCategory") or {}).get("Equals", []):
            if "readOnly" not in fields:
                return "all"
            result = "some"
    return result


@collector("guardduty", "GuardDuty")
def guardduty(ctx: Context):
    client = ctx.client("guardduty")
    for detector in ctx.pages(client, "list_detectors", "DetectorIds"):
        if client.get_detector(DetectorId=detector).get("Status") == "ENABLED":
            return ctx.check("GuardDuty", "on")
        return ctx.check("GuardDuty", "off", "A detector exists but is suspended.")
    ctx.check("GuardDuty", "off", "No detector in this region.")


@collector("config", "Config")
def config(ctx: Context):
    client = ctx.client("config")
    recorders = client.describe_configuration_recorders().get("ConfigurationRecorders", [])
    statuses = client.describe_configuration_recorder_status().get("ConfigurationRecordersStatus", [])
    if not any(s.get("recording") for s in statuses):
        note = "A recorder exists but is stopped." if recorders else "No recorder in this region."
        return ctx.check("Config", "off", note)
    _, channels = ctx.attempt("Config delivery", client.describe_delivery_channel_status)
    deliveries = [("Recorder", s) for s in statuses if s.get("recording")]
    for c in (channels or {}).get("DeliveryChannelsStatus", []):
        deliveries += [("History to S3", c.get("configHistoryDeliveryInfo") or {})]
        deliveries += [("Notifications", c.get("configStreamDeliveryInfo") or {})]
    problems = [
        f"{what}: {d.get('lastErrorMessage') or d.get('lastErrorCode') or 'no reason given'}"
        for what, d in deliveries
        if str(d.get("lastStatus")).lower() == "failure"
    ]
    if problems:
        note = f"The recorder is on, but AWS reports errors. {'. '.join(problems)}."
        return _check_delivery(ctx, "Config", "failing", note)
    everything = any((r.get("recordingGroup") or {}).get("allSupported") for r in recorders)
    ctx.check("Config", "on" if everything else "partial", "" if everything else "Only some resource types.")


@collector("securityhub", "Security Hub")
def security_hub(ctx: Context):
    ok, hub = ctx.attempt(
        "Security Hub",
        ctx.client("securityhub").describe_hub,
        absent=("InvalidAccessException", "ResourceNotFoundException"),
    )
    status = "unknown" if not ok else "on" if hub else "off"
    ctx.check("Security Hub", status, "" if hub else "Not enabled in this region." if ok else "")


@collector("accessanalyzer", "Access Analyzer")
def access_analyzer(ctx: Context):
    found = ctx.pages(ctx.client("accessanalyzer"), "list_analyzers", "analyzers")
    running = [a for a in found if a.get("status") == "ACTIVE"]
    # The other types look for unused or internal access, not for resources shared with outsiders.
    active = [a["name"] for a in running if a.get("type") in ("ACCOUNT", "ORGANIZATION")]
    note = ", ".join(active) or "None here. An organization analyzer in another account would not show."
    if running and not active:
        names = ", ".join(a["name"] for a in running)
        note = f"{names} does not look for outside access. An organization analyzer in another account would not show."
    ctx.check("Access Analyzer", "on" if active else "off", note)


@collector("ssm", "Systems Manager hosts")
def managed_hosts(ctx: Context):
    hosts = ctx.pages(ctx.client("ssm"), "describe_instance_information", "InstanceInformationList")
    ctx.fact("managed_hosts", {h["InstanceId"] for h in hosts if h.get("PingStatus") == "Online"})


def _unlisted(ctx: Context):
    """Return a function that records a resource by ARN unless a collector above already listed it."""
    with ctx.scan.lock:
        known = {_loose(a.arn): a for a in ctx.scan.assets.values() if a.arn and a.account == ctx.account}
        ignored = ctx.scan.facts.get((ctx.account, ctx.region, "aws_managed_keys"), set())
        groups_read = (ctx.account, ctx.region, "security_groups_read") in ctx.scan.facts

    def record(arn: str, tags: dict, source: str) -> Asset | None:
        """Return the asset when it is new."""
        arn = _as_instance(arn)
        asset = known.get(_loose(arn))
        if asset:
            if not asset.tags:
                asset.tags = tags
                if asset.name == asset.id and tags.get("Name"):
                    asset.name = tags["Name"]
            return None
        if arn in ignored:
            return None
        _, _, service, region, _, resource = arn.split(":", 5)
        kind, _, rest = resource.replace(":", "/", 1).partition("/")
        if groups_read and service == "ec2" and kind in ("security-group", "security-group-rule"):
            return None  # EC2 listed every group with its rules, so this one is deleted or already shown in its group
        return ctx.asset(
            service,
            kind.replace("-", " ") if rest else "resource",
            rest or resource,
            arn=arn,
            region=region or "global",
            tags=tags,
            details={"source": source},
        )

    return record


def _check_instances(ctx: Context, found: list[Asset | None]) -> None:
    """Tell deleted instances from live ones among resources that only another service listed.

    AWS can keep the tags of a deleted instance for a while. An instance can also start after EC2 was listed,
    so ask EC2 again about each one before calling it deleted.
    """
    if (ctx.account, ctx.region, "instances_read") not in ctx.scan.facts:
        return  # EC2 could not be read, so there is nothing to compare with
    missing = {
        a.id: a for a in found if a and (a.service, a.type, a.region) == ("ec2", "instance", ctx.region)
    }
    ids = sorted(missing)
    for start in range(0, len(ids), 200):  # AWS accepts 200 values in a filter
        wanted = ids[start : start + 200]
        # A filter leaves out IDs that do not exist. Asking for them by InstanceIds would be an error.
        ok, reservations = ctx.attempt(
            "EC2 instances found by tag only",
            lambda wanted=wanted: list(
                ctx.pages(
                    ctx.client("ec2"),
                    "describe_instances",
                    "Reservations",
                    Filters=[{"Name": "instance-id", "Values": wanted}],
                )
            ),
        )
        if not ok:
            continue
        states = {i["InstanceId"]: i["State"]["Name"] for r in reservations for i in r["Instances"]}
        for id_ in wanted:
            asset = missing[id_]
            asset.state = states.get(id_, "deleted")
            asset.details["source"] = (
                "Started while the scan was running, so its details are missing. Scan again to see them."
                if id_ in states and not asset.gone
                else "Deleted. EC2 no longer has it, but AWS still lists it elsewhere, which can last a while."
            )


def tagged_resources(ctx: Context):
    """Everything tagged that no collector above listed. Runs after them so it can fill in missing tags."""
    record = _unlisted(ctx)
    source = "Found by tag only. It may have been deleted recently."
    pages = ctx.pages(ctx.client("resourcegroupstaggingapi"), "get_resources", "ResourceTagMappingList")
    _check_instances(ctx, [record(r["ResourceARN"], tag_map(r.get("Tags")), source) for r in pages])


tagged_resources.service = "resourcegroupstaggingapi"


def explored_resources(ctx: Context):
    """Everything else AWS Resource Explorer knows, tagged or not, in regions where it is already set up.

    AWS creates an index and a view in a region the first time ListResources is called there, even for a
    caller with read-only permissions. This tool must not change the account, so it calls ListResources only
    after it has seen an active index and a default view, and names that view in the call.
    """
    client = ctx.client("resource-explorer-2")
    missing = ("ResourceNotFoundException",)
    ok, index = ctx.attempt("Resource Explorer", client.get_index, absent=missing)
    if not ok:
        return
    view = ""
    if (index or {}).get("State") in ("ACTIVE", "UPDATING"):
        ok, default = ctx.attempt("Resource Explorer", client.get_default_view, absent=missing)
        if not ok:
            return
        view = (default or {}).get("ViewArn") or ""
    ctx.fact("explorer_ready", bool(view))
    if not view:
        return
    record = _unlisted(ctx)
    found = []
    # A page size of 1000 would turn pagination off and cut the list short.
    pages = client.get_paginator("list_resources").paginate(ViewArn=view, PaginationConfig={"PageSize": 500})
    for page in pages:
        for r in page.get("Resources", []):
            # A view can also hold other regions and accounts, which are scanned in their own right.
            if r.get("OwningAccountId", ctx.account) == ctx.account and r.get("Region") in (
                ctx.region,
                "global",
            ):
                found.append(record(r["Arn"], {}, "Found by AWS Resource Explorer."))
    _check_instances(ctx, found)


explored_resources.service = "resource-explorer-2"


def _as_instance(arn: str) -> str:
    """The ARN of the EC2 instance behind a Systems Manager one, so that one machine is listed once.

    Systems Manager gives machines outside EC2 an ID that starts with mi-. Those have no other entry and stay.
    """
    return re.sub(r"^(arn:[^:]+):ssm:([^:]*:[^:]*):managed-instance/(i-)", r"\1:ec2:\2:instance/\3", arn)


def _loose(arn: str) -> str:
    """Some services leave the account out of an ARN, so compare without it."""
    parts = arn.split(":", 5)
    return ":".join(parts[:4] + parts[5:])
