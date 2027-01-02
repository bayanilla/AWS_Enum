"""Runs a scan: works out which accounts and regions to cover, then runs every collector on them."""

from __future__ import annotations

import difflib
import logging
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import asdict, dataclass, field, replace

import boto3
import botocore.session
from botocore.credentials import AssumeRoleCredentialFetcher, DeferredRefreshableCredentials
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
from .context import CLIENT_CONFIG, Context, classify, expired
from .model import Account, Check, Gap, Scan
from .permissions import guard
from .store import STOPPED, Store, unread

log = logging.getLogger(__name__)
WORKERS = 24  # collectors at once in one account
ACCOUNTS_AT_ONCE = 5
# Collectors at once across every account. Five accounts would use 120 without it. AWS limits requests for each
# account and region apart, so this protects this computer and its connection more than it protects AWS.
CALLS_AT_ONCE = 64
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
    accounts_at_once: int = ACCOUNTS_AT_ONCE
    calls_at_once: int = CALLS_AT_ONCE

    def validate(self) -> None:
        if not 1 <= self.accounts_at_once <= 25:
            raise ScanError("Accounts at once must be between 1 and 25.")
        if not 4 <= self.calls_at_once <= 512:
            raise ScanError("Calls at once must be between 4 and 512.")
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
        "external_id": bool(options.external_id),  # whether one was used, never the ID itself
        "accounts_at_once": options.accounts_at_once,
        "calls_at_once": options.calls_at_once,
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


def run(scan: Scan, options: Options, session=None, store: Store | None = None) -> Scan:
    """Run a scan to the end. Problems are recorded on the scan and never raised.

    Uses `session` when given, which must already be guarded, and the profile in `options` otherwise.
    Each account is written to `store` as it finishes. Without one, results are kept in memory only.
    """
    return _finish(scan, options, session, store, None)


# Results of an account that a new run can improve, and so that a scan can be asked to read again.
AGAIN = ("partial", "denied", "failed", "stopped", "waiting")


def resume(
    scan: Scan, options: Options, session=None, store: Store | None = None, results: tuple[str, ...] = ()
) -> Scan:
    """Carry on a scan that stopped early: scan the accounts that are not finished, and keep the rest.

    With `results`, scan exactly the accounts that have one of those results instead. That reads partly scanned
    accounts again, for example after their role was given a missing permission.
    """
    wrong = sorted(set(results) - set(AGAIN))
    if wrong:
        raise ScanError(f"Accounts with the result {wrong[0]!r} cannot be scanned again.")
    return _finish(scan, options, session, store, lambda a: _left(a, results))


def _left(account: Account | dict, results: tuple[str, ...] = ()) -> bool:
    """Whether a run that carries on a scan should scan this account."""
    account = asdict(account) if isinstance(account, Account) else account
    if account["result"] == "inactive":
        return False  # suspended or closed, so nobody can scan it
    if results:
        return (account["result"] or "waiting") in results
    return account["status"] != "done"


def resumable(described: dict, results: tuple[str, ...] = ()) -> bool:
    """Whether a saved scan has accounts left that a new run could finish, or accounts with these results."""
    return described["status"] in STOPPED and any(_left(a, results) for a in described["accounts"])


def resume_options(described: dict, external_id: str = "") -> Options:
    """The options a saved scan was started with. The external ID is not saved, so it is given again."""
    saved = described["options"]
    return Options(
        saved.get("profile", ""),
        bool(saved.get("organization")),
        saved.get("role", ""),
        external_id,
        list(saved.get("regions") or []),
        int(saved.get("accounts_at_once") or ACCOUNTS_AT_ONCE),
        int(saved.get("calls_at_once") or CALLS_AT_ONCE),
    )


def _finish(scan: Scan, options: Options, session, store: Store | None, left) -> Scan:
    """Run or carry on a scan. `left` says which accounts of a saved scan to scan, and is None for a new one.

    `scan.status` is what is saved: whether the scan is finished, or why accounts are left. `scan.outcome` and
    `scan.note` say how this run ended, for whoever started it. The two differ when a run could not start, or
    when it ended badly but left no account unfinished.
    """
    scan.store = store or scan.store or Store(memory=True)
    resuming = left is not None
    if not scan.store.claim(scan.id):
        # The other process owns what is saved about this scan, so nothing is written here.
        scan.status = scan.outcome = "failed"
        scan.message = scan.note = "This scan is already running in another AWS Enum window or terminal."
        return scan
    # As the store has it: whoever started this run may have marked the scan as running already.
    was = scan.store.describe(scan.id) if resuming else None
    saved = (was["status"], was["message"], was["finished"]) if was else None
    scan.status, scan.message, scan.finished = "running", "", None
    scan.outcome, scan.note = "", ""
    started = False
    try:
        scan.store.update(scan)
        session = session or open_session(options.profile)
        place = _prepare(scan, options, session, resuming)
        started = True
        _scan_accounts(scan, options, session, place, left)
        if scan.signed_out.is_set():
            finished = sum(a.status == "done" for a in scan.accounts)
            scan.status = "paused"
            scan.message = (
                f"Your AWS sign-in ran out after {finished} of {len(scan.accounts)} accounts. Sign in again, "
                "then choose Resume. Every finished account was kept."
            )
        else:
            scan.status = "cancelled" if scan.cancelled.is_set() else "done"
    except ScanError as error:
        scan.status, scan.message = "failed", str(error)
    except Exception as error:
        log.exception("Scan failed")
        scan.status, scan.message = "failed", f"Unexpected error: {classify(error)[1]}"
    scan.outcome, scan.note = scan.status, scan.message
    if saved and not started:
        # Carrying on could not begin, so the saved scan stays as it was.
        scan.status, scan.message, scan.finished = saved
    else:
        scan.finished = time.time()
        settled = bool(scan.accounts) and not any(_left(a) for a in scan.accounts)
        if settled and (scan.status == "cancelled" or (resuming and scan.status in ("paused", "failed"))):
            # Every account has finished results, so nothing is left to carry on, however this run ended.
            scan.status, scan.message = "done", ""
            if scan.outcome == "paused":
                scan.note = (
                    "Your AWS sign-in ran out before every account you chose was scanned again. The others are "
                    "as they were. Sign in again, then scan them again."
                )
    try:
        scan.store.update(scan)
    finally:
        scan.store.release(scan.id)
    return scan


def _prepare(scan: Scan, options: Options, session, resuming: bool) -> Place:
    """Find out where the scan runs and which accounts it has. Nothing is scanned yet."""
    identity = identify(session)
    own = identity["Account"]
    partition = identity["Arn"].split(":")[1]
    _check_regions(options.regions, [partition])
    home = _HOME.get(partition, "us-east-1")
    if resuming:
        first = scan.caller.split(":")[4] if scan.caller.count(":") >= 4 else scan.accounts[0].id
        if own != first:
            raise ScanError(
                f"This scan was started from account {first}, and you are signed in to {own}. Sign in to "
                f"{first} to carry on, or start a new scan."
            )
        if options.organization and not options.role:
            raise ScanError("Give the name of the role to use in each member account.")
    scan.caller = identity["Arn"]
    scan.notices = credential_warnings(session, identity["Arn"])

    members, management = _organization(scan, session, own, home, required=options.organization)
    known = {own} | {a.id for a in members} | management
    if not resuming:
        current = next((a for a in members if a.id == own), None) or Account(own, _alias(session, home))
        scan.accounts = [current]
        if options.organization:
            scan.accounts += [a for a in members if a.id != own]
    known |= {a.id for a in scan.accounts}
    scan.store.update(scan)
    # What the scan itself found out is saved before any account is, so that it is there however the run ends.
    # What an earlier run noted for accounts it did not scan stays until each of them is scanned.
    scan.store.save_shared(scan, checks=False)
    return Place(own, partition, home, known)


def _scan_accounts(scan: Scan, options: Options, session, place: Place, left) -> None:
    scan.slots = threading.BoundedSemaphore(options.calls_at_once)
    # Accounts that finished in an earlier run, or that are suspended or closed, are left as they are.
    waiting = [a for a in scan.accounts if (left or _left)(a)]
    with scan.lock:
        scan.run = {"accounts": len(waiting), "finished": 0, "failed": 0}

    def one(account: Account) -> None:
        if scan.cancelled.is_set() or scan.signed_out.is_set():
            return
        went = _scan_one(scan, session, account, place, options)
        with scan.lock:
            if went != "aside":  # an account that was set aside is still to be scanned
                scan.run["finished"] += 1
                scan.run["failed"] += went != "done"

    with ThreadPoolExecutor(options.accounts_at_once, thread_name_prefix="account") as pool:
        list(pool.map(one, waiting))
    _add_unchecked(scan, [a for a in scan.accounts if _left(a)], options)
    scan.store.save_shared(scan)


@dataclass
class Place:
    """Where a scan runs: what every account in it has in common."""

    own: str  # the account that the scan started from
    partition: str
    home: str
    known: set[str]  # accounts that are the person's own


def _scan_one(scan: Scan, session, account: Account, place: Place, options: Options) -> str:
    """Scan one account into results of its own, then write them all at once.

    An account that fails keeps nothing half read. One whose scan is cut short by the sign-in running out is
    left as it was, to be scanned again. So is an account that already had finished results, when the new scan
    of it does not finish: only a finished scan of an account replaces a finished one.

    Returns how it went: "done", "failed", "kept" for earlier results that stay, or "aside" for an account
    that the sign-in ran out on.
    """
    part = scan.part(account)
    before = replace(account)
    account.status, account.result, account.message = "scanning", "", ""
    account.started, account.finished = time.time(), None
    account.tasks_done = account.tasks_total = 0
    error = None
    try:
        in_account = session if account.id == place.own else _assume(session, account.id, place, options)
        _scan_account(part, in_account, account, place, options.regions)
    except Exception as caught:  # one failing account must not stop the others
        error = caught
        if not isinstance(caught, ClientError | BotoCoreError):
            log.exception("Account %s failed", account.id)
    account.finished = time.time()
    if part.expired.is_set() or (error and expired(error)):
        if scan.signed_out.is_set() or not _signed_in(session):
            scan.signed_out.set()
        else:
            error = error or ScanError("AWS said that the credentials for this account had run out.")
    if scan.signed_out.is_set():
        # Whatever was read came from credentials that were running out, so none of it is kept.
        _put_back(account, before)
        return "aside"
    why = ""  # why this scan of the account did not finish
    if error:
        reason, message = classify(error)
        why = str(error) if isinstance(error, ScanError) else message
        account.status, account.message = "failed", why
        account.result = "denied" if reason == "denied" else "failed"
        part = scan.part(account)
        part.add_gap(Gap(account.id, "global", "Whole account", reason, why))
    elif scan.cancelled.is_set():
        account.status, account.result = "failed", "stopped"
        account.message = why = "Stopped before it finished."
    elif part.unreachable * 2 > account.tasks_total:
        # What was read is kept, but the account is not counted as scanned, so that carrying on reads it again.
        account.status, account.result = "failed", "failed"
        account.message = why = (
            f"AWS gave no answer to {part.unreachable} of {account.tasks_total} requests in this account, which "
            "points to the network and not to the account. Check the connection, then scan it again."
        )
    else:
        account.status = "done"
        account.result = "partial" if any(unread(g) for g in part.gaps.values()) else "complete"
    if why and before.status == "done":
        _put_back(account, before, f"{KEPT} {why}")
        return "kept"
    try:
        scan.store.save_account(scan, account, part)
    except BaseException:
        _put_back(account, before)  # nothing was written, so the account is as it was
        raise
    return "failed" if why else "done"


KEPT = "A later scan of this account did not finish, so these are the results of the scan before it."


def _put_back(account: Account, before: Account, note: str = "") -> None:
    """Leave an account as it was before this attempt to scan it, which saved nothing."""
    for name in ("status", "result", "message", "regions", "blocked", "started", "finished"):
        setattr(account, name, getattr(before, name))
    account.tasks_done = account.tasks_total = 0
    if note:
        account.message = note


def _signed_in(session) -> bool:
    """Whether the sign-in that the scan started with still works."""
    try:
        identify(session)
        return True
    except ScanError:
        return False


def _add_unchecked(scan: Scan, accounts: list[Account], options: Options) -> None:
    """Count accounts that were not scanned as unknown, so that they are not missing from the log totals."""
    for account in accounts:
        checked = {(c.account, c.region, c.source) for c in scan.checks}
        if scan.store:
            checked |= scan.store.checked(scan.id, account.id)  # an account stopped part way has some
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


def _organization(scan: Scan, session, own: str, home: str, required: bool) -> tuple[list[Account], set[str]]:
    """The organization's accounts, and the ID of its management account if there is one.

    Also read for a single account, to tell inside sharing from outside. A member account can usually see which
    account manages it but not list the others, so the management account is returned even when the list is refused.
    """
    management = set()
    client = session.client("organizations", region_name=home, config=CLIENT_CONFIG)
    try:
        organization = client.describe_organization()["Organization"]
        scan.organization = organization["Id"]
        management = {organization["MasterAccountId"]} if organization.get("MasterAccountId") else set()
        if required and own in management:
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
                    account.result = "inactive"
                accounts.append(account)
        return accounts, management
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
        return [], management


def _assume(session, account: str, place: Place, options: Options):
    """A session in a member account, whose credentials renew themselves for as long as the sign-in lasts.

    A role session lasts an hour unless the role allows more, and never more than an hour when the sign-in is
    itself a role. Renewing means that neither limit ends a long scan. Nothing is written to disk.
    """
    extra = {"RoleSessionName": "aws-enum"}
    if options.external_id:
        extra["ExternalId"] = options.external_id
    source = session._session

    def sts(service: str, **keys):
        # The home region, because an account that is limited to other regions refuses the default one.
        return source.create_client(service, region_name=place.home, config=CLIENT_CONFIG, **keys)

    fetcher = AssumeRoleCredentialFetcher(
        sts,
        session.get_credentials(),
        f"arn:{place.partition}:iam::{account}:role/{options.role.lstrip('/')}",
        extra_args=extra,
    )
    core = botocore.session.Session()
    # AWS's description of each service is read from disk once for the scan, not once for each account.
    core.register_component("data_loader", source.get_component("data_loader"))
    core._credentials = DeferredRefreshableCredentials(fetcher.fetch_credentials, "assume-role")
    assumed = boto3.Session(botocore_session=core, region_name=place.home)
    guard(assumed)
    assumed.get_credentials().get_frozen_credentials()  # assume the role now, so a refusal is known at once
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
            if expired(error):
                raise  # asking every other region would get the same answer
            refusal = refusal or error
    return first, [], refusal


def _scan_account(scan: Scan, session, account: Account, place: Place, wanted: list[str]) -> None:
    """Collect and analyze one account. `scan` holds this account only."""
    partition, home, known = place.partition, place.home, place.known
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
        account.tasks_done, account.tasks_total = 0, scan.tasks_total
    with ThreadPoolExecutor(WORKERS, thread_name_prefix="collect") as pool:
        list(pool.map(_collect, first))
        list(pool.map(_collect, tagged))
        list(pool.map(_collect, explored))
    if not scan.expired.is_set() and not scan.signed_out.is_set():
        analyze(scan, account.id)


def _collect(task: tuple[Context, str, object]) -> None:
    with task[0].scan.slots or nullcontext():
        _collect_now(task)


def _collect_now(task: tuple[Context, str, object]) -> None:
    ctx, label, function = task
    try:
        if ctx.scan.halted:
            return
        function(ctx)
        with ctx.scan.lock:
            ctx.scan.facts.setdefault((ctx.account, ctx.region, "answered"), set()).add(label)
    except Exception as error:  # one failing service must not stop the scan
        if expired(error):
            ctx.scan.expired.set()  # the account is set aside and read again, so this is not a gap
            return
        # No such address, for a service that AWS does not list in this region. A time-out is a gap.
        missing_here = isinstance(error, EndpointConnectionError) and ctx.call_region not in (
            ctx.session.get_available_regions(function.service, ctx.partition) or [ctx.call_region]
        )
        if classify(error)[0] == "unreachable" and not missing_here:
            with ctx.scan.lock:
                ctx.scan.unreachable += 1
        if label in SOURCES:
            status = "n/a" if missing_here else "unknown"
            ctx.scan.add(Check(ctx.account, ctx.region, label, status, classify(error)[1]))
        if not missing_here:
            ctx.gap(label, error)
    finally:
        with ctx.scan.lock:
            ctx.scan.tasks_done += 1
            if ctx.scan.accounts:
                ctx.scan.accounts[0].tasks_done = ctx.scan.tasks_done
