"""What a scan produces. Everything is plain data so a scan can be saved and exported as JSON."""

from __future__ import annotations

import threading
import time
from dataclasses import asdict, dataclass, field

SEVERITIES = ("critical", "high", "medium", "low")
# Results of a visibility check. "unknown" means the check could not run, which is not the same as "off".
# "blocked" means an organization policy denies the service, so nobody in the account can use it.
STATUSES = ("on", "partial", "off", "blocked", "unknown", "n/a")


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


@dataclass
class Account:
    id: str
    name: str = ""
    status: str = "pending"  # pending | scanning | done | failed
    message: str = ""
    regions: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)  # regions where a policy denies most calls


class Scan:
    """Results of one scan. Collectors on many threads add to it, so additions take a lock."""

    def __init__(self, scan_id: str, options: dict):
        self.id = scan_id
        self.options = options
        self.status = "running"  # running | done | cancelled | failed
        self.message = ""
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
        # These count the account being scanned now.
        self.tasks_done = 0
        self.tasks_total = 0
        self.lock = threading.Lock()
        self.cancelled = threading.Event()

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

    def progress(self) -> dict:
        with self.lock:
            return {
                "id": self.id,
                "status": self.status,
                "message": self.message,
                "started": self.started,
                "finished": self.finished,
                "caller": self.caller,
                "organization": self.organization,
                "notices": self.notices,
                "options": self.options,
                "accounts": [asdict(a) for a in self.accounts],
                "tasks_done": self.tasks_done,
                "tasks_total": self.tasks_total,
                "counts": {
                    "assets": sum(not a.gone for a in self.assets.values()),
                    "findings": len(self.findings),
                    "gaps": len(self.gaps),
                },
            }

    def to_dict(self) -> dict:
        result = self.progress()
        with self.lock:
            result["assets"] = [{**asdict(a), "key": a.key} for a in self.assets.values()]
            order = {s: i for i, s in enumerate(SEVERITIES)}
            result["findings"] = [asdict(f) for f in sorted(self.findings, key=lambda f: order[f.severity])]
            result["checks"] = [asdict(c) for c in self.checks]
            result["gaps"] = [asdict(g) for g in self.gaps.values()]
        return result
