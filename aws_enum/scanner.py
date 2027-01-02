"""Runs a scan: works out which accounts and regions to cover, then runs every collector on them."""

from __future__ import annotations

import difflib
import logging
import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import boto3
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    EndpointConnectionError,
    NoCredentialsError,
    ProfileNotFound,
)

from .analyze import analyze
from .collect_global import GLOBAL
from .collect_regional import REGIONAL, SOURCES, explored_resources, tagged_resources
from .context import CLIENT_CONFIG, Context, classify
from .model import Account, Check, Gap, Scan
from .permissions import guard

log = logging.getLogger(__name__)
WORKERS = 24
ALL_SOURCES = (*SOURCES, "VPC flow logs", "Host access")
_ROLE = re.compile(r"[\w+=,.@/-]{1,512}")
_REGION = re.compile(r"[a-z]{2,}(-[a-z]+)+-\d+")
_HOME = {"aws-us-gov": "us-gov-west-1", "aws-cn": "cn-north-1"}


class ScanError(Exception):
    """A problem the person can fix, worded for them."""


class NotConnected(ScanError):
    """There are no credentials at all, which is where everyone starts."""


@dataclass
class Options:
    profile: str = ""
    organization: bool = False
    role: str = ""
    external_id: str = ""
    regions: list[str] = field(default_factory=list)  # empty means every enabled region

    def validate(self) -> None:
        if self.organization and not self.role:
            raise ScanError("Give the name of the role to use in each member account.")
        if self.role and not _ROLE.fullmatch(self.role):
            raise ScanError("That does not look like a role name. Use the name only, not the ARN.")
        for region in self.regions:
            if not _REGION.fullmatch(region):
                raise ScanError(f"{region!r} is not a region name.")
        _check_regions(self.regions, boto3.Session().get_available_partitions())


def _check_regions(regions: list[str], partitions: list[str]) -> None:
    """A mistyped region has no address to connect to, which would look like a region with nothing in it."""
    session = boto3.Session()
    real = {r for p in partitions for r in session.get_available_regions("ec2", p)}
    for region in regions:
        if region not in real:
            close = difflib.get_close_matches(region, sorted(real), 5)
            close.sort(key=lambda r: sorted(r) != sorted(region))  # swapped letters are the likeliest mistake
            raise ScanError(
                f"AWS has no region called {region!r} for this account."
                + (f" Did you mean {close[0]}?" if close else "")
            )


def new_scan(options: Options) -> Scan:
    options.validate()
    shown = {
        "profile": options.profile,
        "organization": options.organization,
        "role": options.role,
        "regions": options.regions,
    }
    return Scan(f"{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-{secrets.token_hex(3)}", shown)


def open_session(profile: str = ""):
    try:
        session = boto3.Session(profile_name=profile or None)
    except ProfileNotFound as error:
        raise ScanError(f"There is no AWS profile called {profile!r} on this computer.") from error
    guard(session)
    return session


def identify(session) -> dict:
    """Who these credentials belong to, or a ScanError that says how to fix them."""
    region = session.region_name or "us-east-1"
    try:
        return session.client("sts", region_name=region, config=CLIENT_CONFIG).get_caller_identity()
    except NoCredentialsError as error:
        raise NotConnected(
            "No AWS credentials were found. Run `aws login` or `aws configure sso` first, or see Help in the page."
        ) from error
    except (ClientError, BotoCoreError) as error:
        raise ScanError(
            f"AWS did not accept these credentials. They may have expired, so sign in again and retry. ({error})"
        ) from error


def credential_warnings(session, caller: str) -> list[str]:
    """Advice about the credentials in use. They still work, so these do not stop a scan."""
    warnings = []
    if caller.endswith(":root"):
        warnings.append("You are signed in as the root user. Use a role with read-only access instead.")
    credentials = session.get_credentials()
    # Long-term access keys start with AKIA and temporary ones with ASIA.
    if credentials and (credentials.access_key or "").startswith("AKIA"):
        warnings.append(
            "This profile uses a long-lived access key. AWS recommends temporary credentials, for example through "
            "single sign-on (`aws configure sso`)."
        )
    return warnings


def run(scan: Scan, options: Options, session=None) -> Scan:
    """Run a scan to the end. Problems are recorded on the scan and never raised.

    Uses `session` when given, which must already be guarded, and the profile in `options` otherwise.
    """
    try:
        _run(scan, options, session or open_session(options.profile))
        scan.status = "cancelled" if scan.cancelled.is_set() else "done"
    except ScanError as error:
        scan.status, scan.message = "failed", str(error)
    except Exception as error:
        log.exception("Scan failed")
        scan.status, scan.message = "failed", f"Unexpected error: {classify(error)[1]}"
    scan.finished = time.time()
    return scan


def _run(scan: Scan, options: Options, session) -> None:
    identity = identify(session)
    own = identity["Account"]
    partition = identity["Arn"].split(":")[1]
    _check_regions(options.regions, [partition])
    home = _HOME.get(partition, "us-east-1")
    scan.caller = identity["Arn"]
    scan.notices += credential_warnings(session, identity["Arn"])

    members = _organization(scan, session, own, home, required=options.organization)
    known = {own} | {a.id for a in members}
    current = next((a for a in members if a.id == own), None) or Account(own, _alias(session, home))
    scan.accounts = [current]
    if options.organization:
        scan.accounts += [a for a in members if a.id != own]

    closed = {a.id for a in scan.accounts if a.status == "failed"}  # suspended or closed
    for account in scan.accounts:
        if scan.cancelled.is_set():
            break
        if account.id in closed:
            continue
        try:
            in_account = (
                session if account.id == own else _assume(session, account.id, partition, home, options)
            )
            account.status = "scanning"
            _scan_account(scan, in_account, account, partition, home, known, options.regions)
            account.status = "done" if not scan.cancelled.is_set() else "failed"
            if scan.cancelled.is_set():
                account.message = "Stopped before it finished."
        except (ClientError, BotoCoreError) as error:
            reason, message = classify(error)
            account.status, account.message = "failed", message
            scan.add_gap(Gap(account.id, "global", "Whole account", reason, message))
    _add_unchecked(scan, [a for a in scan.accounts if a.status != "done" and a.id not in closed], options)


def _add_unchecked(scan: Scan, accounts: list[Account], options: Options) -> None:
    """Count accounts that were not scanned as unknown, so that they are not missing from the log totals."""
    checked = {(c.account, c.region, c.source) for c in scan.checks}
    for account in accounts:
        # Its own regions cannot be listed from outside, so assume the same ones as the starting account.
        for region in account.regions or sorted(set(options.regions)) or scan.accounts[0].regions:
            for source in ALL_SOURCES:
                if (account.id, region, source) not in checked:
                    note = f"This account was not scanned. {account.message}".strip()
                    scan.add(Check(account.id, region, source, "unknown", note))


def _alias(session, home: str) -> str:
    try:
        aliases = session.client("iam", region_name=home, config=CLIENT_CONFIG).list_account_aliases()
        return next(iter(aliases["AccountAliases"]), "")
    except (ClientError, BotoCoreError):
        return ""  # only a display name


def _organization(scan: Scan, session, own: str, home: str, required: bool) -> list[Account]:
    """The organization's accounts. Also read for a single account, to tell inside sharing from outside."""
    client = session.client("organizations", region_name=home, config=CLIENT_CONFIG)
    try:
        organization = client.describe_organization()["Organization"]
        scan.organization = organization["Id"]
        if required and organization.get("MasterAccountId") == own:
            scan.notices.append(
                "This scan started from the management account. AWS recommends using that account only for tasks "
                "that need it. Next time, start from a delegated administrator account."
            )
        accounts = []
        for page in client.get_paginator("list_accounts").paginate():
            for a in page["Accounts"]:
                account = Account(a["Id"], a.get("Name", ""))
                state = a.get("State") or a.get("Status")
                if state != "ACTIVE":
                    account.status, account.message = "failed", f"The account is {str(state).lower()}."
                accounts.append(account)
        return accounts
    except (ClientError, BotoCoreError) as error:
        if required:
            raise ScanError(
                "These credentials cannot list the organization's accounts. Use the management account or a "
                f"delegated administrator, or scan this account alone. ({classify(error)[1]})"
            ) from error
        if "AWSOrganizationsNotInUse" not in str(error):
            reason, message = classify(error)
            what = "Organization account list (other accounts of yours may be reported as outside accounts)"
            scan.add_gap(Gap(own, "global", what, reason, message))
        return []


def _assume(session, account: str, partition: str, home: str, options: Options):
    extra = {"ExternalId": options.external_id} if options.external_id else {}
    credentials = session.client("sts", region_name=home, config=CLIENT_CONFIG).assume_role(
        RoleArn=f"arn:{partition}:iam::{account}:role/{options.role.lstrip('/')}",
        RoleSessionName="aws-enum",
        **extra,
    )["Credentials"]
    assumed = boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
        region_name=home,
    )
    guard(assumed)
    return assumed


def _enabled_regions(session, partition: str, home: str) -> tuple[str, list[str], ClientError | None]:
    """A region that answers, and the account's enabled regions.

    Newer AWS accounts are limited to one home region, which can be any region, so a refusal means asking
    the next one.
    """
    first = session.region_name or home
    refusal = None
    for region in dict.fromkeys([first, home, *session.get_available_regions("ec2", partition)]):
        try:
            found = session.client("ec2", region_name=region, config=CLIENT_CONFIG).describe_regions()
            return region, sorted(r["RegionName"] for r in found["Regions"]), None
        except ClientError as error:
            refusal = refusal or error
    return first, [], refusal


def _scan_account(scan, session, account: Account, partition, home, known, wanted: list[str]) -> None:
    open_region, enabled, error = _enabled_regions(session, partition, home)
    if wanted:
        account.regions = sorted(set(wanted))
    elif enabled:
        account.regions = enabled
    else:
        account.regions = sorted(session.get_available_regions("ec2", partition))
        reason, message = classify(error)
        scan.add_gap(Gap(account.id, "global", "Enabled regions (tried all of them)", reason, message))

    def context(region: str) -> Context:
        return Context(scan, session, account.id, region, partition, home, known, open_region)

    first = [(context("global"), label, f) for label, f in GLOBAL.items()]
    first += [(context(r), label, f) for r in account.regions for label, f in REGIONAL.items()]
    tagged = [(context(r), "Tagged resources", tagged_resources) for r in account.regions]
    explored = [(context(r), "Resource Explorer", explored_resources) for r in account.regions]
    with scan.lock:
        scan.tasks_done, scan.tasks_total = 0, len(first) + len(tagged) + len(explored)
    with ThreadPoolExecutor(WORKERS) as pool:
        list(pool.map(_collect, first))
        list(pool.map(_collect, tagged))
        list(pool.map(_collect, explored))
    analyze(scan, account.id)


def _collect(task: tuple[Context, str, object]) -> None:
    ctx, label, function = task
    try:
        if ctx.scan.cancelled.is_set():
            return
        function(ctx)
        with ctx.scan.lock:
            ctx.scan.facts.setdefault((ctx.account, ctx.region, "answered"), set()).add(label)
    except Exception as error:  # one failing service must not stop the scan
        # No such address, for a service that AWS does not list in this region. A time-out is a gap.
        missing_here = isinstance(error, EndpointConnectionError) and ctx.call_region not in (
            ctx.session.get_available_regions(function.service, ctx.partition) or [ctx.call_region]
        )
        if label in SOURCES:
            status = "n/a" if missing_here else "unknown"
            ctx.scan.add(Check(ctx.account, ctx.region, label, status, classify(error)[1]))
        if not missing_here:
            ctx.gap(label, error)
    finally:
        with ctx.scan.lock:
            ctx.scan.tasks_done += 1
