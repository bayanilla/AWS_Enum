"""What a scan produces. Everything is plain data so a scan can be saved and exported as JSON."""

from __future__ import annotations

import threading
import time
from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low")
# Results of a visibility check. "unknown" means the check could not run, which is not the same as "off".
# "blocked" means an organization policy denies the service, so nobody in the account can use it.
STATUSES = ("on", "partial", "off", "blocked", "unknown", "n/a")


CATEGORIES = ("Network", "Compute", "Storage", "Databases", "Identity", "Everything else")
_SERVICE_CATEGORY = {
    **dict.fromkeys(
        (
            "elasticloadbalancing",
            "cloudfront",
            "route53",
            "apigateway",
            "globalaccelerator",
            "network-firewall",
        ),
        "Network",
    ),
    **dict.fromkeys(
        ("lambda", "ecs", "eks", "ecr", "autoscaling", "batch", "elasticbeanstalk", "lightsail", "apprunner"),
        "Compute",
    ),
    **dict.fromkeys(("s3", "elasticfilesystem", "fsx", "backup", "glacier"), "Storage"),
    **dict.fromkeys(("rds", "dynamodb", "elasticache", "memorydb", "redshift", "es"), "Databases"),
    **dict.fromkeys(("iam", "sso", "cognito-idp", "cognito-identity"), "Identity"),
}
# EC2 covers several categories. Its other types, such as subnets, gateways and security groups, are network parts.
_EC2_CATEGORY = {
    **dict.fromkeys(
        (
            "instance",
            "image",
            "launch template",
            "key pair",
            "spot instances request",
            "reserved instances",
            "dedicated host",
        ),
        "Compute",
    ),
    **dict.fromkeys(("volume", "snapshot"), "Storage"),
}
# Settings and access lists of the database services, named as in their ARNs. AWS creates default ones in accounts
# that have no database, so they must not count as databases.
_DATABASE_SETTINGS = {
    *("parametergroup", "subnetgroup", "securitygroup", "acl", "user", "usergroup"),  # all but RDS
    *("pg", "cluster pg", "og", "subgrp", "secgrp", "es"),  # RDS
}


def category(service: str, type_: str) -> str:
    """The group that the Overview and the Assets filter put an asset in."""
    if service == "ec2":
        return _EC2_CATEGORY.get(type_, "Network")
    found = _SERVICE_CATEGORY.get(service, "Everything else")
    return "Everything else" if found == "Databases" and type_ in _DATABASE_SETTINGS else found


# Types whose reach from the internet the scan works out: from addresses, security groups, ACLs and routes, or from a
# resource policy, sharing setting or public endpoint. For any other type, False only means that nothing was checked.
REACH_CHECKED = frozenset(
    {
        "instance",
        "network interface",
        "load balancer",
        "database",
        "data warehouse",
        "database snapshot",
        "snapshot",
        "image",
        "bucket",
        "distribution",
        "search domain",
        "function",
        "kubernetes cluster",
        "container repository",
        "api",
        "queue",
        "topic",
        "secret",
        "key",
    }
)


def reach(type_: str, public: bool | None) -> str:
    """Whether an asset can be reached from the internet: "yes", "no", "unknown", or "not checked"."""
    if public:
        return "yes"
    if public is None:
        return "unknown"
    return "no" if type_ in REACH_CHECKED else "not checked"


@dataclass
class Asset:
    account: str
    region: str
    service: str
    type: str
    id: str
    arn: str = ""
    name: str = ""
    state: str = ""
    created: str = ""
    public: bool | None = (
        False  # reachable from the internet or open to everyone; None when it could not be told
    )
    tags: dict = field(default_factory=dict)
    details: dict = field(default_factory=dict)

    @property
    def gone(self) -> bool:
        """A deleted instance. It stays in the results, so that its ID can be looked up, but is not counted."""
        return self.type == "instance" and self.state in ("terminated", "deleted")

    @property
    def key(self) -> str:
        return self.arn or f"{self.account}/{self.region}/{self.service}/{self.type}/{self.id}"


@dataclass
class Finding:
    severity: str
    category: str  # exposure | identity | visibility
    title: str
    detail: str
    next_step: str
    account: str
    region: str
    asset: str = ""  # Asset.key, when the finding is about one asset
    asset_name: str = ""


@dataclass
class Check:
    """One incident response data source in one place."""

    account: str
    region: str
    source: str
    status: str
    note: str = ""
    failing: bool = False  # on, but AWS reports that the logs do not arrive


@dataclass
class Gap:
    """Something the scan could not see."""

    account: str
    region: str
    what: str
    reason: str  # denied | unreachable | not set up | error
    message: str
    count: int = 1


# How far the scan got in one account. Only "complete" means that every check gave an answer.
#   complete | partial (some checks gave no answer) | denied (the role could not be used) | failed (another error)
#   | stopped (the scan was stopped part way) | inactive (suspended or closed) | "" (not scanned yet)
RESULTS = ("complete", "partial", "denied", "failed", "stopped", "inactive", "")
# Reasons for a gap that leave something unread. "not set up" is an answer, so it is not one of them.
UNREAD = ("denied", "unreachable", "error")


@dataclass
class Account:
    id: str
    name: str = ""
    status: str = "pending"  # pending | scanning | done | failed
    message: str = ""
    regions: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)  # regions where a policy denies most calls
    result: str = ""  # one of RESULTS
    tasks_done: int = 0
    tasks_total: int = 0
    started: float | None = None
    finished: float | None = None


def integrity(accounts: list[Account] | list[dict]) -> dict:
    """How much of what the scan set out to cover was covered. Anything short of all of it is incomplete."""
    results = [a.result if isinstance(a, Account) else a.get("result", "") for a in accounts]
    counts = {name or "waiting": results.count(name) for name in RESULTS}
    discovered = len(results)
    # A suspended or closed account cannot be scanned by anyone, so it is not held against the scan.
    active = discovered - counts["inactive"]
    return {
        "discovered": discovered,
        "active": active,
        **counts,
        "percent": round(100 * counts["complete"] / active, 1) if active else 0.0,
        "status": "complete" if active and counts["complete"] == active else "incomplete",
    }


class Scan:
    """Results of one scan. Collectors on many threads add to it, so additions take a lock.

    A scan of several accounts keeps each account's results apart. Collectors and analysis work on a part
    (see `part`), which holds one account and nothing else. A finished part is written to the store and let go,
    so the scan itself holds only the accounts and their states.
    """

    def __init__(self, scan_id: str, options: dict, store=None):
        self.id = scan_id
        self.options = options
        # What is saved: running, done, or why accounts are left (cancelled | failed | paused | interrupted).
        self.status = "running"
        self.message = ""
        # How the run of it in this process ended, for whoever started that run. A run that scans some accounts
        # again can fail and leave the scan as finished as it was.
        self.outcome = ""
        self.note = ""
        self.run = {"accounts": 0, "finished": 0, "failed": 0}  # the accounts that this run scans
        self.started = time.time()
        self.finished: float | None = None
        self.caller = ""
        self.organization = ""
        self.notices: list[str] = []  # advice about how the scan was run
        self.accounts: list[Account] = []
        self.assets: dict[str, Asset] = {}
        self.findings: list[Finding] = []
        self.checks: list[Check] = []
        self.gaps: dict[tuple, Gap] = {}
        # Raw facts that analysis needs but the results do not show, keyed (account, region, name).
        self.facts: dict[tuple[str, str, str], object] = {}
        # In a part these count its account. The scan's own totals are in progress().
        self.tasks_done = 0
        self.tasks_total = 0
        self.lock = threading.Lock()
        self.cancelled = threading.Event()
        self.expired = threading.Event()  # AWS said that the credentials used here have run out
        self.signed_out = threading.Event()  # the sign-in behind the whole scan has run out
        self.unreachable = 0  # collectors that got no answer from AWS at all
        self.slots = None  # limits how many collectors run at once, across every account
        self.store = store  # where finished accounts are kept; None for a scan that lives in memory only

    def part(self, account: Account) -> Scan:
        """An empty set of results for one account. It shares only the signals to stop."""
        part = Scan(self.id, self.options)
        part.accounts = [account]
        part.cancelled, part.signed_out, part.slots = self.cancelled, self.signed_out, self.slots
        return part

    @property
    def halted(self) -> bool:
        """Whether collectors should stop: the scan was stopped, or its credentials no longer work."""
        return self.cancelled.is_set() or self.signed_out.is_set() or self.expired.is_set()

    def add_asset(self, asset: Asset) -> Asset:
        with self.lock:
            return self.assets.setdefault(asset.key, asset)

    def add(self, item: Finding | Check) -> None:
        with self.lock:
            (self.findings if isinstance(item, Finding) else self.checks).append(item)

    def add_gap(self, gap: Gap) -> None:
        """Record a gap once, counting repeats such as one refusal per bucket."""
        with self.lock:
            existing = self.gaps.setdefault((gap.account, gap.region, gap.what, gap.reason), gap)
            if existing is not gap:
                existing.count += 1

    def describe(self) -> dict:
        """The scan without its results."""
        with self.lock:
            return {
                "id": self.id,
                "status": self.status,
                "message": self.message,
                "started": self.started,
                "finished": self.finished,
                "caller": self.caller,
                "organization": self.organization,
                "notices": list(self.notices),
                "options": self.options,
                "accounts": [asdict(a) for a in self.accounts],
                "integrity": integrity(self.accounts),
            }

    def progress(self) -> dict:
        result = self.describe()
        with self.lock:
            result["outcome"], result["note"], result["run"] = self.outcome, self.note, dict(self.run)
        if self.store:
            # Several accounts can be under way at once, so the totals add them up.
            under_way = [a for a in result["accounts"] if a["status"] == "scanning"]
            result["tasks_done"] = sum(a["tasks_done"] for a in under_way)
            result["tasks_total"] = sum(a["tasks_total"] for a in under_way)
            result["counts"] = self.store.counts(self.id)
            return result
        with self.lock:
            result["tasks_done"], result["tasks_total"] = self.tasks_done, self.tasks_total
            result["counts"] = {
                "assets": sum(not a.gone for a in self.assets.values()),
                "findings": len(self.findings),
                "gaps": len(self.gaps),
            }
        return result

    def to_dict(self) -> dict:
        if self.store:
            return self.store.export(self.id)
        result = self.progress()
        with self.lock:
            result["assets"] = [{**asdict(a), "key": a.key} for a in self.assets.values()]
            order = {s: i for i, s in enumerate(SEVERITIES)}
            result["findings"] = [asdict(f) for f in sorted(self.findings, key=lambda f: order[f.severity])]
            result["checks"] = [asdict(c) for c in self.checks]
            result["gaps"] = [asdict(g) for g in self.gaps.values()]
        return result
