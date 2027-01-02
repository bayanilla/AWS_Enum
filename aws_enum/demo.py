"""A simulated organization, held in memory by moto, so the tool can be tried without an AWS account.

The scan itself is the real one. Only the AWS side is simulated.
"""

from __future__ import annotations

import io
import json
import os
import zipfile
from contextlib import suppress

import boto3
from moto import mock_aws
from moto.backends import get_backend
from moto.core.responses import ActionResult
from moto.ec2.responses.elastic_block_store import ElasticBlockStore

from .permissions import ALLOWED

OUTSIDE_ACCOUNT = "999988887777"
ROLE = "SecurityAudit"


def start_empty() -> None:
    """Replace AWS with an empty simulation for this process."""
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN"):
        os.environ.pop(name, None)
    os.environ.update(
        AWS_ACCESS_KEY_ID="testing",
        AWS_SECRET_ACCESS_KEY="testing",
        AWS_DEFAULT_REGION="us-east-1",
        AWS_CONFIG_FILE=os.devnull,
        AWS_SHARED_CREDENTIALS_FILE=os.devnull,
        MOTO_EC2_LOAD_DEFAULT_AMIS="false",
    )
    _honour_public_snapshot_filter()
    mock_aws().start()
    # moto loads a service when it is first called. Loading two at once from different threads can lock up or
    # fail, which a scan of several accounts would do, so load every service the scan reads now.
    for service in ALLOWED:
        with suppress(Exception):  # moto does not simulate every service
            get_backend(service)


def start() -> dict[str, str]:
    """Replace AWS with the simulation for this process and return its accounts by name."""
    start_empty()
    organizations = boto3.client("organizations")
    organizations.create_organization(FeatureSet="ALL")
    accounts = {"management": boto3.client("sts").get_caller_identity()["Account"]}
    for name in ("production", "development"):
        created = organizations.create_account(Email=f"{name}@example.com", AccountName=name)
        accounts[name] = created["CreateAccountStatus"]["AccountId"]
    _management(boto3.Session())
    _production(_inside(accounts["production"]))
    _development(_inside(accounts["development"]))
    return accounts


def _honour_public_snapshot_filter() -> None:
    """AWS can list only the snapshots that are public. moto ignores that request and returns them all."""
    original = ElasticBlockStore.describe_snapshots

    def describe_snapshots(self):
        if "all" not in self._get_param("RestorableByUserIds", []):
            return original(self)
        found = self.ec2_backend.describe_snapshots()
        return ActionResult({"Snapshots": [s for s in found if "all" in s.create_volume_permission_groups]})

    ElasticBlockStore.describe_snapshots = describe_snapshots


def _inside(account: str):
    role = f"arn:aws:iam::{account}:role/{ROLE}"
    found = boto3.client("sts").assume_role(RoleArn=role, RoleSessionName="seed")["Credentials"]
    return boto3.Session(found["AccessKeyId"], found["SecretAccessKey"], found["SessionToken"], "us-east-1")


def _trust(principal: dict | str, condition: dict | None = None) -> str:
    statement = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        statement["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def _management(session) -> None:
    s3 = session.client("s3")
    s3.create_bucket(Bucket="example-org-trail")
    trail = session.client("cloudtrail")
    trail.create_trail(Name="org-trail", S3BucketName="example-org-trail", IsMultiRegionTrail=True)
    trail.start_logging(Name="org-trail")
    for region in ("us-east-1", "eu-west-1"):
        session.client("guardduty", region).create_detector(Enable=True)


def _network(session, region: str, name: str) -> tuple[str, str]:
    ec2 = session.client("ec2", region)
    vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.20.1.0/24")["Subnet"]["SubnetId"]
    ec2.create_tags(Resources=[vpc, subnet], Tags=[{"Key": "Name", "Value": name}])
    gateway = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    table = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)
    return vpc, subnet


def _group(session, region: str, vpc: str, name: str, ports: list[int], cidr: str = "0.0.0.0/0") -> str:
    ec2 = session.client("ec2", region)
    group = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": cidr}]} for p in ports
        ],
    )
    return group


def _host(session, region: str, subnet: str, group: str, name: str, public: bool, tokens: str) -> str:
    ec2 = session.client("ec2", region)
    return ec2.run_instances(
        ImageId="ami-0123456789abcdef0",
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.medium",
        MetadataOptions={"HttpTokens": tokens, "HttpEndpoint": "enabled"},
        NetworkInterfaces=[
            {"DeviceIndex": 0, "SubnetId": subnet, "Groups": [group], "AssociatePublicIpAddress": public}
        ],
        TagSpecifications=[
            {
                "ResourceType": "instance",
                "Tags": [{"Key": "Name", "Value": name}, {"Key": "Owner", "Value": "platform-team"}],
            }
        ],
    )["Instances"][0]["InstanceId"]


def _production(session) -> None:
    region = "us-east-1"
    vpc, subnet = _network(session, region, "production")
    web = _group(session, region, vpc, "web", [80, 443])
    admin = _group(session, region, vpc, "bastion", [22])
    inside = _group(session, region, vpc, "internal", [5432], "10.20.0.0/16")
    _host(session, region, subnet, admin, "bastion-01", True, "optional")
    web_host = _host(session, region, subnet, web, "web-01", True, "required")
    _host(session, region, subnet, inside, "billing-worker", False, "required")
    ec2 = session.client("ec2")
    ip = ec2.allocate_address(Domain="vpc")["AllocationId"]
    ec2.associate_address(AllocationId=ip, InstanceId=web_host)
    web_instance = ec2.describe_instances(InstanceIds=[web_host])["Reservations"][0]["Instances"][0]
    interface = web_instance["NetworkInterfaces"][0]["NetworkInterfaceId"]
    ec2.assign_private_ip_addresses(NetworkInterfaceId=interface, SecondaryPrivateIpAddressCount=1)
    unrouted = ec2.create_subnet(VpcId=vpc, CidrBlock="10.20.2.0/24")["Subnet"]["SubnetId"]
    _host(session, region, unrouted, admin, "report-runner", True, "required")
    volume = ec2.create_volume(AvailabilityZone="us-east-1a", Size=40)["VolumeId"]
    snapshot = ec2.create_snapshot(VolumeId=volume, Description="billing backup")["SnapshotId"]
    ec2.modify_snapshot_attribute(
        SnapshotId=snapshot, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"]
    )
    session.client("rds").create_db_instance(
        DBInstanceIdentifier="billing",
        DBInstanceClass="db.t3.medium",
        Engine="postgres",
        AllocatedStorage=50,
        MasterUsername="example",
        MasterUserPassword="example-password",
        StorageEncrypted=True,
        VpcSecurityGroupIds=[inside],
    )
    s3 = session.client("s3")
    for bucket in ("example-prod-invoices", "example-prod-website"):
        s3.create_bucket(Bucket=bucket)
    everyone = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::example-prod-website/*",
    }
    s3.put_bucket_policy(
        Bucket="example-prod-website", Policy=json.dumps({"Version": "2012-10-17", "Statement": [everyone]})
    )
    s3.put_bucket_acl(Bucket="example-prod-invoices", ACL="public-read")
    iam = session.client("iam")
    iam.create_role(
        RoleName="vendor-monitoring",
        AssumeRolePolicyDocument=_trust({"AWS": f"arn:aws:iam::{OUTSIDE_ACCOUNT}:root"}),
    )
    iam.create_user(UserName="deploy-bot")
    iam.create_access_key(UserName="deploy-bot")
    session.client("dynamodb").create_table(
        TableName="orders",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    session.client("secretsmanager").create_secret(Name="billing/database", SecretString="example")
    zone = session.client("route53").create_hosted_zone(Name="example.com", CallerReference="demo")[
        "HostedZone"
    ]
    session.client("route53").change_resource_record_sets(
        HostedZoneId=zone["Id"],
        ChangeBatch={
            "Changes": [
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": "www.example.com",
                        "Type": "A",
                        "TTL": 300,
                        "ResourceRecords": [{"Value": "192.0.2.10"}],
                    },
                }
            ]
        },
    )


def _development(session) -> None:
    region = "eu-west-1"
    vpc, subnet = _network(session, region, "development")
    _host(
        session,
        region,
        subnet,
        _group(session, region, vpc, "anything", [3389]),
        "test-desktop",
        True,
        "optional",
    )
    _group(session, region, vpc, "old-database", [3306])
    iam = session.client("iam")
    role = iam.create_role(
        RoleName="ci-deploy", AssumeRolePolicyDocument=_trust({"Service": "lambda.amazonaws.com"})
    )["Role"]["Arn"]
    iam.create_user(UserName="alex")
    iam.create_login_profile(UserName="alex", Password="Example-password-1")
    iam.attach_user_policy(UserName="alex", PolicyArn=_admin_policy(iam))
    code = io.BytesIO()
    with zipfile.ZipFile(code, "w") as archive:
        archive.writestr("main.py", "def handler(event, context): return 'ok'")
    functions = session.client("lambda", region)
    functions.create_function(
        FunctionName="webhook",
        Runtime="python3.13",
        Role=role,
        Handler="main.handler",
        Code={"ZipFile": code.getvalue()},
        Environment={"Variables": {"API_TOKEN": "do-not-show-this"}},
    )
    functions.add_permission(
        FunctionName="webhook", StatementId="open", Action="lambda:InvokeFunction", Principal="*"
    )
    session.client("sqs", region).create_queue(QueueName="jobs", tags={"Owner": "data-team"})


def _admin_policy(iam) -> str:
    document = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    return iam.create_policy(PolicyName="full-access", PolicyDocument=json.dumps(document))["Policy"]["Arn"]
