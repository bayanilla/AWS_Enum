"""The CloudFormation template for the read-only role that an organization scan uses in each account."""

import re
from pathlib import Path

import boto3


def test_the_role_template_creates_a_read_only_role_that_trusts_one_account(accounts):
    template = (Path(__file__).parent.parent / "deploy" / "aws-enum-readonly-role.yaml").read_text()
    boto3.client("cloudformation", "us-east-1").create_stack(
        StackName="aws-enum-readonly",
        TemplateBody=template,
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Parameters=[
            {"ParameterKey": "TrustedAccountId", "ParameterValue": "111122223333"},
            {"ParameterKey": "ExternalId", "ParameterValue": "example-id"},
        ],
    )
    iam = boto3.client("iam")
    role = iam.get_role(RoleName="AWSEnumReadOnly")["Role"]
    # The simulator does not attach AWS's own policies, so these are read from the template.
    attached = set(re.findall(r"iam::aws:policy/(\w+)", template))
    assert attached == {"SecurityAudit", "AWSResourceExplorerReadOnlyAccess"}  # as the README and Help say
    assert "Policies:" not in template and "PolicyDocument:" not in template.replace(
        "AssumeRolePolicyDocument:", ""
    )
    assert not iam.list_role_policies(RoleName="AWSEnumReadOnly")["PolicyNames"]
    (statement,) = role["AssumeRolePolicyDocument"]["Statement"]
    assert statement["Action"] == "sts:AssumeRole"
    assert statement["Principal"] == {"AWS": "arn:aws:iam::111122223333:root"}
    assert statement["Condition"]["StringEquals"] == {"sts:ExternalId": "example-id"}
    assert statement["Condition"]["ArnLike"] == {"aws:PrincipalArn": "arn:aws:iam::111122223333:*"}
    readme = (Path(__file__).parent.parent / "README.md").read_text()
    assert all(name in readme for name in attached)
