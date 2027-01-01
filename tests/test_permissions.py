import boto3
import pytest

from aws_enum import permissions
from aws_enum.permissions import BlockedOperation


@pytest.fixture
def session(accounts):
    session = boto3.Session(region_name="us-east-1")
    permissions.guard(session)
    return session


def test_only_read_operations_are_listed():
    for service, (_, operations) in permissions.ALLOWED.items():
        for operation in operations:
            assert operation.startswith(("Describe", "List", "Get")) or (service, operation) == (
                "sts",
                "AssumeRole",
            )


def test_operations_that_return_stored_data_are_not_listed():
    for service, operation in (
        ("s3", "GetObject"),
        ("secretsmanager", "GetSecretValue"),
        ("ssm", "GetParameter"),
        ("lambda", "GetFunction"),
        ("sqs", "ReceiveMessage"),
        ("dynamodb", "Scan"),
        ("logs", "GetLogEvents"),
    ):
        assert not permissions.is_allowed(service, operation)


def test_every_listed_operation_exists_and_passes_the_guard(session):
    """Catches typos, and services whose event name differs from the client name."""
    for service, (_, operations) in permissions.ALLOWED.items():
        client = session.client(service)
        model = client.meta.service_model
        assert set(operations) <= set(model.operation_names), service
        for operation in operations:
            client.meta.events.emit(f"provide-client-params.{model.service_id.hyphenize()}.{operation}")


def test_guard_lets_profiles_sign_in(session):
    for service, operation in permissions._SIGN_IN:
        model = session.client(service).meta.service_model
        assert operation in model.operation_names
        session.events.emit(f"provide-client-params.{model.service_id.hyphenize()}.{operation}")


@pytest.mark.parametrize(
    ("service", "method", "arguments"),
    [
        ("ec2", "terminate_instances", {"InstanceIds": ["i-1"]}),
        ("s3", "delete_bucket", {"Bucket": "example"}),
        ("s3", "get_object", {"Bucket": "example", "Key": "x"}),
        ("secretsmanager", "get_secret_value", {"SecretId": "x"}),
        ("iam", "create_user", {"UserName": "x"}),
    ],
)
def test_guard_blocks_everything_else(session, service, method, arguments):
    with pytest.raises(BlockedOperation):
        getattr(session.client(service), method)(**arguments)


def test_policy_is_read_only():
    policy = permissions.iam_policy()
    actions = policy["Statement"][0]["Action"]
    assert "s3:ListAllMyBuckets" in actions
    assert not any("*" in a for a in actions)
    assert all(a.split(":")[1].startswith(("Describe", "List", "Get", "GET", "Search")) for a in actions)
