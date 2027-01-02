"""The complete list of AWS API calls this tool is able to make.

Every session gets a hook that refuses any operation not listed here, so the tool cannot change an
account or read stored data (objects, secrets, parameters) even when run with administrator credentials.
The IAM policy printed by `aws-enum policy` is generated from the same table.
"""

from __future__ import annotations

# boto3 service name -> (IAM prefix, operations)
ALLOWED: dict[str, tuple[str, tuple[str, ...]]] = {
    "sts": ("sts", ("GetCallerIdentity", "AssumeRole")),
    "organizations": ("organizations", ("DescribeOrganization", "ListAccounts")),
    "iam": (
        "iam",
        (
            "GetAccountAuthorizationDetails",
            "GetAccountSummary",
            "GetAccessKeyLastUsed",
            "GetLoginProfile",
            "ListAccessKeys",
            "ListAccountAliases",
            "ListMFADevices",
            "ListUsers",
        ),
    ),
    "s3": (
        "s3",
        (
            "ListBuckets",
            "GetBucketAcl",
            "GetBucketLocation",
            "GetBucketLogging",
            "GetBucketPolicy",
            "GetBucketPolicyStatus",
            "GetBucketVersioning",
            "GetPublicAccessBlock",
        ),
    ),
    "s3control": ("s3", ("GetPublicAccessBlock",)),
    "cloudfront": ("cloudfront", ("ListDistributions",)),
    "route53": ("route53", ("ListHostedZones", "ListResourceRecordSets")),
    "ec2": (
        "ec2",
        (
            "DescribeAddresses",
            "DescribeFlowLogs",
            "DescribeImages",
            "DescribeInstances",
            "DescribeNetworkAcls",
            "DescribeNetworkInterfaces",
            "DescribeRegions",
            "DescribeRouteTables",
            "DescribeSecurityGroups",
            "DescribeSnapshots",
            "DescribeSubnets",
            "DescribeVolumes",
            "DescribeVpcs",
        ),
    ),
    "elbv2": ("elasticloadbalancing", ("DescribeLoadBalancers", "DescribeListeners")),
    "elb": ("elasticloadbalancing", ("DescribeLoadBalancers",)),
    "autoscaling": ("autoscaling", ("DescribeAutoScalingGroups",)),
    "rds": (
        "rds",
        (
            "DescribeDBClusters",
            "DescribeDBClusterSnapshots",
            "DescribeDBClusterSnapshotAttributes",
            "DescribeDBInstances",
            "DescribeDBSnapshots",
            "DescribeDBSnapshotAttributes",
        ),
    ),
    "redshift": ("redshift", ("DescribeClusters",)),
    "dynamodb": ("dynamodb", ("ListTables",)),
    "elasticache": ("elasticache", ("DescribeCacheClusters",)),
    "opensearch": ("es", ("ListDomainNames", "DescribeDomains")),
    "efs": ("elasticfilesystem", ("DescribeFileSystems",)),
    "lambda": ("lambda", ("ListFunctions", "ListFunctionUrlConfigs", "GetPolicy")),
    "ecs": ("ecs", ("ListClusters", "ListServices", "DescribeServices")),
    "eks": ("eks", ("ListClusters", "DescribeCluster")),
    "ecr": ("ecr", ("DescribeRepositories", "GetRepositoryPolicy")),
    "apigateway": ("apigateway", ("GetRestApis",)),
    "apigatewayv2": ("apigateway", ("GetApis",)),
    "sqs": ("sqs", ("ListQueues", "GetQueueAttributes")),
    "sns": ("sns", ("ListTopics", "GetTopicAttributes")),
    "secretsmanager": ("secretsmanager", ("ListSecrets", "GetResourcePolicy")),
    "kms": ("kms", ("ListKeys", "DescribeKey", "GetKeyPolicy")),
    "acm": ("acm", ("ListCertificates",)),
    "cloudformation": ("cloudformation", ("DescribeStacks",)),
    "logs": ("logs", ("DescribeLogGroups",)),
    "ssm": ("ssm", ("DescribeInstanceInformation",)),
    "resourcegroupstaggingapi": ("tag", ("GetResources",)),
    # ListResources can make Resource Explorer set itself up. See explored_resources in collect_regional.py.
    "resource-explorer-2": ("resource-explorer-2", ("GetIndex", "GetDefaultView", "ListResources")),
    "cloudtrail": ("cloudtrail", ("DescribeTrails", "GetTrailStatus", "GetEventSelectors")),
    "guardduty": ("guardduty", ("ListDetectors", "GetDetector")),
    "config": (
        "config",
        (
            "DescribeConfigurationRecorders",
            "DescribeConfigurationRecorderStatus",
            "DescribeDeliveryChannelStatus",
        ),
    ),
    "securityhub": ("securityhub", ("DescribeHub",)),
    "accessanalyzer": ("access-analyzer", ("ListAnalyzers",)),
}

# Operations whose IAM action has a different name from the API call.
_IAM_ACTION = {
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
    ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock",
    ("s3control", "GetPublicAccessBlock"): "s3:GetAccountPublicAccessBlock",
    ("resource-explorer-2", "ListResources"): "resource-explorer-2:Search",
    ("apigateway", "GetRestApis"): "apigateway:GET",
    ("apigatewayv2", "GetApis"): "apigateway:GET",
}
# GetCallerIdentity needs no permission; AssumeRole belongs on the caller, scoped to the role it assumes.
_NOT_IN_POLICY = {("sts", "GetCallerIdentity"), ("sts", "AssumeRole")}
# Calls botocore itself makes to turn a local profile (SSO, web identity, `aws login`) into credentials.
_SIGN_IN = {
    ("sts", "AssumeRoleWithWebIdentity"),
    ("sso", "GetRoleCredentials"),
    ("sso-oidc", "CreateToken"),
    ("signin", "CreateOAuth2Token"),
}


class BlockedOperation(RuntimeError):
    """Raised before any request is sent for an operation outside the allow-list."""


def is_allowed(service: str, operation: str) -> bool:
    return service in ALLOWED and operation in ALLOWED[service][1]


def guard(session) -> None:
    """Refuse every operation outside ALLOWED on clients later created from a boto3 session."""

    def check(event_name: str, **_):
        # event_name is provide-client-params.<service>.<Operation>
        _, service, operation = event_name.split(".", 2)
        service = _EVENT_SERVICE.get(service, service)
        if not is_allowed(service, operation) and (service, operation) not in _SIGN_IN:
            raise BlockedOperation(f"{service}:{operation} is not on the read-only allow-list")

    session.events.register_first("provide-client-params", check)


# botocore names events after the service's hyphenated id, which can differ from the client name.
_EVENT_SERVICE = {
    "elastic-load-balancing-v2": "elbv2",
    "elastic-load-balancing": "elb",
    "auto-scaling": "autoscaling",
    "route-53": "route53",
    "s3-control": "s3control",
    "secrets-manager": "secretsmanager",
    "cloudwatch-logs": "logs",
    "config-service": "config",
    "resource-groups-tagging-api": "resourcegroupstaggingapi",
    "api-gateway": "apigateway",
}


def iam_actions() -> list[str]:
    actions = set()
    for service, (prefix, operations) in ALLOWED.items():
        for operation in operations:
            if (service, operation) not in _NOT_IN_POLICY:
                actions.add(_IAM_ACTION.get((service, operation), f"{prefix}:{operation}"))
    return sorted(actions)


def iam_policy() -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AwsEnumReadOnly", "Effect": "Allow", "Action": iam_actions(), "Resource": "*"}
        ],
    }
