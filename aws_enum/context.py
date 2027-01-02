"""What a collector works with: clients for one account and region, and ways to record what it finds."""

from __future__ import annotations

import threading
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from datetime import datetime

from botocore import exceptions as aws_errors
from botocore.config import Config
from botocore.exceptions import ClientError, ConnectTimeoutError, EndpointConnectionError, ReadTimeoutError

from . import policy
from .model import Asset, Check, Finding, Gap, Scan

CLIENT_CONFIG = Config(
    connect_timeout=5,
    read_timeout=30,
    retries={"mode": "standard", "max_attempts": 5},
    user_agent_extra="aws-enum",
)
_DENIED = ("AccessDenied", "Unauthorized", "NotAuthorized", "AuthorizationError", "Forbidden")
_POLICY_BLOCK = "service control policy"  # part of what AWS says when an organization policy denies a call
_lock_maker = threading.Lock()
CLIENTS_KEPT = 64  # for each account being scanned


def _client_lock(session) -> threading.Lock:
    """Creating clients from a shared boto3 session is not thread safe. Each session has its own lock, so
    accounts that are scanned at the same time do not wait for one another."""
    with _lock_maker:
        return vars(session).setdefault("_aws_enum_lock", threading.Lock())


# What AWS answers once temporary credentials have run out.
_EXPIRED_CODES = {"ExpiredToken", "ExpiredTokenException", "RequestExpired", "TokenRefreshRequired"}
# What botocore raises when it cannot renew credentials, for example after a single sign-on session ends.
_EXPIRED_ERRORS = tuple(
    getattr(aws_errors, name)
    for name in (
        "UnauthorizedSSOTokenError",
        "SSOTokenLoadError",
        "TokenRetrievalError",
        "CredentialRetrievalError",
        "NoCredentialsError",
        "RefreshWithMFAUnsupportedError",
        "LoginRefreshRequired",
        "LoginTokenLoadError",
    )
    if hasattr(aws_errors, name)
)


def expired(error: Exception) -> bool:
    """Whether an error means that the credentials have run out, which signing in again fixes."""
    if isinstance(error, ClientError):
        return error.response.get("Error", {}).get("Code", "") in _EXPIRED_CODES
    return isinstance(error, _EXPIRED_ERRORS)


def classify(error: Exception) -> tuple[str, str]:
    """Turn an exception into a gap reason and a short message."""
    if isinstance(error, ClientError):
        detail = error.response.get("Error", {})
        code = detail.get("Code", "")
        reason = "denied" if any(word in code for word in _DENIED) else "error"
        return reason, f"{code}: {detail.get('Message', '')}"[:400]
    if isinstance(error, EndpointConnectionError | ConnectTimeoutError | ReadTimeoutError):
        return "unreachable", str(error)[:400]
    return "error", f"{type(error).__name__}: {error}"[:400]


def blocked_by_organization(message: str) -> bool:
    return _POLICY_BLOCK in message.lower()


def tag_map(tags) -> dict[str, str]:
    """Normalise the tag shapes AWS uses (Key/Value, key/value, TagKey/TagValue, plain map)."""
    if isinstance(tags, dict):
        return dict(tags)
    result = {}
    for tag in tags or []:
        key = tag.get("Key") or tag.get("key") or tag.get("TagKey")
        if key:
            result[key] = tag.get("Value") or tag.get("value") or tag.get("TagValue") or ""
    return result


def text(value) -> str:
    if value is None:
        return ""
    return value.isoformat() if isinstance(value, datetime) else str(value)


class Context:
    def __init__(
        self,
        scan: Scan,
        session,
        account: str,
        region: str,
        partition: str,
        home_region: str,
        known: set[str],
        open_region: str = "",
    ):
        self.scan = scan
        self.session = session
        self.account = account
        self.partition = partition
        self.home_region = home_region
        self.known_accounts = known
        # A region that answers. It differs from home_region in accounts limited to another region.
        self.open_region = open_region or home_region
        # Where API calls go, and the region recorded on results ("global" for account-wide collectors).
        self.call_region = home_region if region == "global" else region
        self.region = region

    def client(self, service: str, region: str | None = None):
        # Clients are safe to share between threads and slow to make, so an account keeps the ones it made last.
        # Collectors go region by region, so a small number covers nearly every request. Each one takes about a
        # third of a megabyte, which is why an account does not keep them all.
        region = region or self.call_region
        with _client_lock(self.session):
            made = vars(self.session).setdefault("_aws_enum_clients", OrderedDict())
            if (service, region) in made:
                made.move_to_end((service, region))
            else:
                made[service, region] = self.session.client(service, region_name=region, config=CLIENT_CONFIG)
                if len(made) > CLIENTS_KEPT:
                    made.popitem(last=False)
            return made[service, region]

    def together(self, function, items, workers: int = 8) -> list:
        """Run `function` on each item, a few at a time, and return the results in order.

        The helpers count toward the scan's limit on calls at once. The collector that asks gives up its own
        place while it waits for them, so that collectors waiting on helpers can never use up every place.
        """
        slots = self.scan.slots

        def limited(item):
            with slots or nullcontext():
                return function(item)

        if slots:
            slots.release()
        try:
            with ThreadPoolExecutor(workers, thread_name_prefix="collect") as pool:
                return list(pool.map(limited, items))
        finally:
            if slots:
                slots.acquire()

    def pages(self, client, operation: str, key: str, **kwargs):
        """Yield every item under `key` from a list call, following pagination."""
        if client.can_paginate(operation):
            for page in client.get_paginator(operation).paginate(**kwargs):
                yield from page.get(key) or []
        else:
            yield from getattr(client, operation)(**kwargs).get(key) or []

    def arn(
        self, service: str, resource: str, *, region: str | None = None, account: str | None = None
    ) -> str:
        region = self.region if region is None else region
        account = self.account if account is None else account
        return f"arn:{self.partition}:{service}:{'' if region == 'global' else region}:{account}:{resource}"

    def attempt(self, what: str, call, absent: tuple[str, ...] = ()) -> tuple[bool, object]:
        """Run a follow-up call for one resource.

        Returns (True, result), or (True, None) when AWS answers with one of the `absent` error codes,
        or (False, None) after recording a gap. Callers must not read False as "not configured".
        """
        try:
            return True, call()
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") in absent:
                return True, None
            self.gap(what, error)
        except Exception as error:  # one odd resource must not end the collector
            self.gap(what, error)
        return False, None

    def gap(self, what: str, error: Exception) -> None:
        if expired(error):
            # Not a gap in what the role may read. The scanner sets this account aside to be read again.
            self.scan.expired.set()
        reason, message = classify(error)
        self.scan.add_gap(Gap(self.account, self.region, what, reason, message))

    def fact(self, name: str, value) -> None:
        with self.scan.lock:
            self.scan.facts[(self.account, self.region, name)] = value

    def asset(
        self, service: str, type_: str, id_: str, *, region: str | None = None, tags=None, **fields
    ) -> Asset:
        details = {
            k: v for k, v in (fields.pop("details", None) or {}).items() if v not in (None, "", [], {})
        }
        tags = tag_map(tags)
        return self.scan.add_asset(
            Asset(
                account=self.account,
                region=region or self.region,
                service=service,
                type=type_,
                id=id_,
                arn=fields.get("arn") or "",
                name=fields.get("name") or tags.get("Name") or id_,
                state=text(fields.get("state")),
                created=text(fields.get("created")),
                public=bool(fields.get("public")),
                tags=tags,
                details=details,
            )
        )

    def finding(
        self,
        severity: str,
        category: str,
        title: str,
        detail: str,
        next_step: str,
        asset: Asset | None = None,
    ):
        self.scan.add(
            Finding(
                severity,
                category,
                title,
                detail,
                next_step,
                self.account,
                asset.region if asset else self.region,
                asset.key if asset else "",
                asset.name if asset else "",
            )
        )

    def check(self, source: str, status: str, note: str = "", failing: bool = False) -> None:
        self.scan.add(Check(self.account, self.region, source, status, note, failing))

    def check_policy(self, asset: Asset, document, severity: str = "high", known: bool = True) -> bool:
        """Report a resource policy that is open to everyone or shared with an unknown account.

        `known` is False when some of the policy could not be read, so finding nothing proves nothing.
        """
        open_statements = policy.public_statements(document)
        if not known and not asset.public:
            asset.public = None
        if open_statements:
            asset.public = True
            allowed = ", ".join(policy.actions(open_statements)[:6])
            self.finding(
                severity,
                "exposure",
                f"{asset.type.capitalize()} policy is open to everyone",
                f"The resource policy lets any AWS principal use: {allowed}.",
                "Name the accounts that need access, or add a condition such as aws:PrincipalOrgID.",
                asset,
            )
        self.report_sharing(asset, policy.external_accounts(document, self.known_accounts))
        return bool(open_statements)

    def report_sharing(self, asset: Asset, accounts) -> None:
        accounts = sorted(set(accounts) - self.known_accounts)
        if accounts:
            asset.details["shared_with"] = accounts
            self.finding(
                "low",
                "exposure",
                f"{asset.type.capitalize()} is shared with an outside account",
                f"Access is granted to {', '.join(accounts)}, which this scan does not recognise as yours.",
                "Confirm who owns the account and that the access is still needed.",
                asset,
            )
