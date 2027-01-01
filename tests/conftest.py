import pytest

from aws_enum import demo, scanner


@pytest.fixture(scope="session")
def accounts():
    return demo.start()


@pytest.fixture(scope="session")
def result(accounts):
    """One scan of the whole simulated organization, shared by the tests that read it."""
    options = scanner.Options(organization=True, role=demo.ROLE, regions=["us-east-1", "eu-west-1"])
    return scanner.run(scanner.new_scan(options), options).to_dict()
