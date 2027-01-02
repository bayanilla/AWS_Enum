"""A searchable copy of AWS documentation, so the assistant can answer from AWS's own words with no network.

The index is one SQLite file. It is built once per release from the Markdown copy of each page that AWS
publishes for machine reading (each guide's llms.txt lists them), plus the Service Authorization Reference
JSON, which names every IAM action and condition key. Analysts get the finished file and never download
anything themselves.

AWS documentation is licensed under CC BY-SA 4.0 (https://aws.amazon.com/terms/), so the index file is too.
It is data, separate from this tool's code and its license. Every passage keeps its page URL for attribution.
"""

from __future__ import annotations

import gzip
import http.client
import json
import os
import re
import shutil
import sqlite3
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

DOCS = "https://docs.aws.amazon.com/"
SERVICE_REFERENCE = "https://servicereference.us-east-1.amazonaws.com/"
LICENSE = (
    "Contains AWS documentation, (c) Amazon Web Services, Inc. or its affiliates, licensed under CC BY-SA 4.0 "
    "(https://creativecommons.org/licenses/by-sa/4.0/). Passages are split and trimmed for search; each keeps "
    "the address of its page. This index file is available under the same license."
)
USER_AGENT = "aws-enum-docs-index"

# (guide path under docs.aws.amazon.com, service names as AWS Enum records them in assets)
CORE_GUIDES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("IAM/latest/UserGuide", ("iam", "sts")),
    ("AWSEC2/latest/UserGuide", ("ec2",)),
    ("vpc/latest/userguide", ("ec2",)),
    ("awscloudtrail/latest/userguide", ("cloudtrail",)),
    ("AmazonCloudWatch/latest/monitoring", ("cloudwatch", "logs")),
    ("AmazonCloudWatch/latest/logs", ("logs",)),
    ("organizations/latest/userguide", ("organizations",)),
    ("kms/latest/developerguide", ("kms",)),
    ("AmazonS3/latest/userguide", ("s3",)),
    ("guardduty/latest/ug", ("guardduty",)),
    ("securityhub/latest/userguide", ("securityhub",)),
    ("config/latest/developerguide", ("config",)),
    ("elasticloadbalancing/latest/userguide", ("elb", "elbv2")),
    ("elasticloadbalancing/latest/application", ("elbv2",)),
    ("elasticloadbalancing/latest/network", ("elbv2",)),
    ("systems-manager/latest/userguide", ("ssm",)),
    ("whitepapers/latest/aws-security-incident-response-guide", ()),
)

PASSAGE_CHARS = 1600  # about 400 tokens: a 3 to 4B model reads the top few of these per question
_LINK = re.compile(r"\[([^\]]+)\]\((https://docs\.aws\.amazon\.com/[^)\s]+?\.md)\)")
_GUIDE_LINK = re.compile(r"\((https://docs\.aws\.amazon\.com/([^)\s]+)/llms\.txt)\)")
_HEADING = re.compile(r"^(#{1,4})\s+(.*)$")
_NOISE = re.compile(r"[\t\u00a0\u200b]+")
_CODE_TABS = frozenset(
    "bash shell powershell python java javascript typescript go golang ruby php rust kotlin swift c++ .net".split()
    + ["aws cli with bash script", "sdk for python (boto3)", "sdk for java 2.x", "sdk for javascript (v3)"]
)
_ANCHOR = re.compile(r'<a name="[^"]*"></a>')
_SERVICE_PAGE = re.compile(
    r"\(([a-z0-9-]+)\)\]\((https://docs\.aws\.amazon\.com/service-authorization/[^)\s]+?)\.md\)"
)
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.*-]*(?::[A-Za-z0-9*][A-Za-z0-9_/${}*-]*)?")
# Words that match too many passages to say anything about what the question is for.
_STOP = frozenset(
    "a an and are as at be but by can could do does for from has have how i if in into is it its may me my "
    "no not of on or our should so than that the their them then there these they this to up was we what when "
    "where which who why will with would you your aws amazon service services account accounts use using "
    "allow allows allowed mean means explain tell show give happen happens".split()
)
ACCESS = (  # Service Authorization Reference annotations, in the words its web pages use
    ("IsPermissionManagement", "Permissions management"),
    ("IsTaggingOnly", "Tagging"),
    ("IsWrite", "Write"),
    ("IsList", "List"),
)


class DocsError(RuntimeError):
    pass


def default_path() -> Path:
    return Path(os.environ.get("AWS_ENUM_DOCS") or Path.home() / ".aws-enum" / "docs" / "aws-docs.sqlite")


# --- Parsing -------------------------------------------------------------------------------------


def page_links(llms_txt: str) -> list[tuple[str, str]]:
    """The (title, address) of every page an llms.txt lists, once each, in order."""
    seen, pages = set(), []
    for title, url in _LINK.findall(llms_txt):
        if url not in seen and not url.endswith("/full.md"):  # full.md repeats the whole guide as one page
            seen.add(url)
            pages.append((title.strip(), url))
    return pages


def guide_paths(root_llms_txt: str) -> list[str]:
    """Every guide that docs.aws.amazon.com/llms.txt lists, as paths such as IAM/latest/UserGuide."""
    return list(dict.fromkeys(path for _, path in _GUIDE_LINK.findall(root_llms_txt)))


def passages(markdown: str, page_title: str) -> list[tuple[str, str]]:
    """Split one page into (section heading, text) passages of about PASSAGE_CHARS each."""
    sections: list[tuple[str, list[str]]] = [(page_title, [])]
    in_code = False
    for raw in markdown.splitlines():
        line = _ANCHOR.sub("", _NOISE.sub(" ", raw)).rstrip()
        if line.lstrip().startswith("```"):
            in_code = not in_code
        heading = None if in_code else _HEADING.match(line)
        if heading and heading[2].strip():
            name = re.sub(r"^\[\s*(.*?)\s*\]$", r"\1", heading[2].strip())  # tab labels like "#### [ JSON ]"
            if len(heading[1]) == 1 and not sections[0][1] and len(sections) == 1:
                sections[0] = (name, [])
            elif name.upper() not in ("JSON", "YAML", "CLI", "CONSOLE"):
                sections.append((name, []))
            continue
        if line.strip() in ("------", "****"):
            continue
        sections[-1][1].append(line)

    out = []
    for heading, lines in sections:
        text = re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()
        # SDK and shell examples answer "how do I code this", which is not what an analyst asks here.
        if len(text) < 40 or heading.lower() in _CODE_TABS:
            continue
        chunk = ""
        for paragraph in text.split("\n\n"):
            if chunk and len(chunk) + len(paragraph) > PASSAGE_CHARS:
                out.append((heading, chunk.strip()))
                chunk = ""
            chunk += paragraph[: PASSAGE_CHARS * 2] + "\n\n"
        if chunk.strip():
            out.append((heading, chunk.strip()))
    return out


def action_passages(reference: dict) -> tuple[list[tuple[str, str]], list[str]]:
    """One passage per IAM action of a service, and every action and condition key name it defines."""
    prefix = reference["Name"]
    service = reference.get("ServiceName") or prefix
    names = [key["Name"] for key in reference.get("ConditionKeys", [])]
    out = []
    for action in reference.get("Actions", []):
        name = f"{prefix}:{action['Name']}"
        names.append(name)
        flags = action.get("Annotations", {}).get("Properties", {})
        access = next((label for key, label in ACCESS if flags.get(key)), "Read")
        lines = [f"{name} is an IAM action of {service}. Access level: {access}."]
        resources = [r["Name"] for r in action.get("Resources", [])]
        lines.append(
            f"Resource types: {', '.join(resources)}."
            if resources
            else 'It does not support resource-level permissions, so a policy must use "Resource": "*".'
        )
        if action.get("ActionConditionKeys"):
            lines.append(f"Condition keys: {', '.join(action['ActionConditionKeys'])}.")
        out.append((name, " ".join(lines)))
    return out, names


# --- Building ------------------------------------------------------------------------------------


def fetch(url: str, attempts: int = 4) -> str:
    """Read one address, waiting and trying again when AWS asks us to slow down."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt == attempts - 1:
                raise DocsError(f"{url} answered {error.code}") from error
        except (urllib.error.URLError, http.client.HTTPException, OSError) as error:
            if attempt == attempts - 1:
                raise DocsError(f"Could not read {url}: {error}") from error
        time.sleep(2**attempt)
    raise AssertionError("unreachable")


SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE names(name TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE VIRTUAL TABLE passages USING fts5(
    title, section, body, guide UNINDEXED, url UNINDEXED, tier UNINDEXED, services UNINDEXED,
    tokenize = 'porter unicode61'
);
"""


def build(
    path: Path,
    full: bool = False,
    get: Callable[[str], str] = fetch,
    workers: int = 4,
    log: Callable[[str], None] = lambda _: None,
) -> dict:
    """Write a new index to path. With full, every guide AWS lists is added after the core ones."""
    guides: list[tuple[str, tuple[str, ...], str]] = [(g, s, "core") for g, s in CORE_GUIDES]
    if full:
        core = {g for g, _ in CORE_GUIDES}
        guides += [(g, (), "reference") for g in guide_paths(get(DOCS + "llms.txt")) if g not in core]
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".partial")
    partial.unlink(missing_ok=True)
    db = sqlite3.connect(partial)
    db.executescript(SCHEMA)
    counts = {"guides": 0, "pages": 0, "passages": 0, "actions": 0, "skipped": 0}
    seen: set[int] = set()  # the same paragraph appears on several pages; keep it once

    def page(item):
        title, url = item
        try:
            return title, url, get(url)
        except DocsError:
            return title, url, None

    with ThreadPoolExecutor(workers) as pool:
        for guide, services, tier in guides:
            try:
                listing = get(f"{DOCS}{guide}/llms.txt")
            except DocsError as error:
                log(f"skipped {guide}: {error}")
                counts["skipped"] += 1
                continue
            name = (listing.splitlines() or [guide])[0].lstrip("# ").strip() or guide
            links = page_links(listing)
            log(f"{guide}: {len(links)} pages")
            for title, url, text in pool.map(page, links):
                if text is None:
                    counts["skipped"] += 1
                    continue
                link = url.removesuffix(".md") + ".html"  # the page people read, for citations
                rows = []
                for section, body in passages(text, title):
                    if hash(body) not in seen:
                        seen.add(hash(body))
                        rows.append((title, section, body, name, link, tier, " ".join(services)))
                db.executemany("INSERT INTO passages VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
                counts["pages"] += 1
                counts["passages"] += len(rows)
            counts["guides"] += 1
            db.commit()

        pages = dict(_SERVICE_PAGE.findall(get(f"{DOCS}service-authorization/latest/reference/llms.txt")))
        general = (
            f"{DOCS}service-authorization/latest/reference/reference_policies_actions-resources-contextkeys"
        )
        listing = json.loads(get(SERVICE_REFERENCE))
        references = pool.map(lambda s: json.loads(get(s["url"])), listing)
        for entry, reference in zip(listing, references, strict=True):
            rows, names = action_passages(reference)
            url = pages.get(entry["service"], general) + ".html"
            db.executemany(
                "INSERT INTO passages VALUES (?, ?, ?, ?, ?, 'action', ?)",
                [
                    (n, "Service Authorization Reference", body, entry["serviceName"], url, entry["service"])
                    for n, body in rows
                ],
            )
            db.executemany("INSERT OR IGNORE INTO names VALUES (?)", [(n.lower(),) for n in names])
            counts["actions"] += len(rows)
            counts["passages"] += len(rows)
        for key in json.loads(get(SERVICE_REFERENCE + "v1/global-condition-keys.json")):
            db.execute("INSERT OR IGNORE INTO names VALUES (?)", (key["Name"].lower(),))
            body = f"{key['Name']} is a global condition key, available in every service. {key.get('Description', '')}"
            page = DOCS + key.get(
                "DocPage", "IAM/latest/UserGuide/reference_policies_condition-keys.html"
            ).lstrip("/")
            db.execute(
                "INSERT INTO passages VALUES (?, 'Global condition keys', ?, 'IAM User Guide', ?, 'action', '')",
                (key["Name"], body, page),
            )

    meta = {
        "built": time.strftime("%Y-%m-%d", time.gmtime()),
        "pack": "full" if full else "core",
        "license": LICENSE,
        **{k: str(v) for k, v in counts.items()},
    }
    db.executemany("INSERT INTO meta VALUES (?, ?)", meta.items())
    db.commit()
    db.execute("INSERT INTO passages(passages) VALUES ('optimize')")
    db.commit()
    db.execute("VACUUM")
    db.close()
    partial.replace(path)
    return meta


def install(source: Path, target: Path | None = None) -> Path:
    """Copy a released index file (.sqlite or .sqlite.gz) to where AWS Enum looks for it."""
    target = target or default_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".partial")
    opener = gzip.open if source.name.endswith(".gz") else open
    with opener(source, "rb") as reader, open(partial, "wb") as writer:
        shutil.copyfileobj(reader, writer)
    Index(partial).info()  # refuse a file that is not an index
    partial.replace(target)
    return target


def install_shipped(folder: Path | None = None, target: Path | None = None) -> Path | None:
    """Install the index file that came with AWS Enum, if it is newer than the one in use.

    Looks in docs-index/ next to the code for aws-docs-*.sqlite.gz. Returns the installed path, or None
    when there was nothing to do. A file that is not an index is left alone and reported by raising."""
    folder = folder or Path(__file__).resolve().parent.parent / "docs-index"
    target = target or default_path()
    shipped = sorted(folder.glob("aws-docs-*.sqlite.gz"), key=lambda p: p.stat().st_mtime)
    if not shipped:
        return None
    source = shipped[-1]
    stamp = target.with_name(target.name + ".source")
    mark = f"{source.name} {source.stat().st_size}"
    if target.is_file() and stamp.is_file() and stamp.read_text() == mark:
        return None
    install(source, target)
    stamp.write_text(mark)
    return target


# --- Searching -----------------------------------------------------------------------------------


@dataclass
class Passage:
    title: str
    section: str
    text: str
    guide: str
    url: str
    tier: str
    score: float = 0.0

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in ("title", "section", "text", "guide", "url")}


class Index:
    """Read-only access to an index file. Opening it checks nothing until it is first used."""

    def __init__(self, path: Path | None = None):
        self.path = path or default_path()
        self._db: sqlite3.Connection | None = None

    @property
    def available(self) -> bool:
        return self.path.is_file()

    def _connect(self) -> sqlite3.Connection:
        if self._db is None:
            if not self.available:
                raise DocsError("The AWS documentation index is not installed.")
            try:
                self._db = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, check_same_thread=False)
                self._db.execute("SELECT 1 FROM passages LIMIT 1")
            except sqlite3.DatabaseError as error:
                self._db = None
                raise DocsError(f"{self.path} is not an AWS Enum documentation index.") from error
        return self._db

    def info(self) -> dict:
        return dict(self._connect().execute("SELECT key, value FROM meta"))

    def search(self, query: str, limit: int = 5, services: Iterable[str] = ()) -> list[Passage]:
        """The passages that best answer query. Core guides, and guides for services in the scan, rank higher."""
        words = [w.strip(".-") for w in _WORD.findall(query)]
        terms = []
        for word in words:
            low = word.lower()
            if len(low) > 1 and low not in _STOP:
                parts = [p for p in re.split(r"[^a-z0-9]+", low) if p]
                terms.append('"' + " ".join(parts) + '"')  # "iam:PassRole" becomes the phrase "iam passrole"
        if not terms:
            return []
        terms = list(dict.fromkeys(terms))
        sql = (
            "SELECT title, section, body, guide, url, tier, services, bm25(passages, 6.0, 3.0, 1.0) "
            "FROM passages WHERE passages MATCH ? ORDER BY rank LIMIT 60"
        )
        # Passages with every word first. Only when too few have them all, any word will do.
        rows = self._connect().execute(sql, (" AND ".join(terms),)).fetchall()
        if len(rows) < limit and len(terms) > 1:
            rows += [
                r for r in self._connect().execute(sql, (" OR ".join(terms),)).fetchall() if r not in rows
            ]
        wanted = set(services)
        named = {w.lower() for w in words if ":" in w}
        found = []
        for title, section, body, guide, url, tier, owners, rank in rows:
            # One short passage per IAM action would otherwise crowd out the guides, unless it was named.
            weight = {"core": 1.6, "action": 2.5 if title.lower() in named else 0.6}.get(tier, 1.0)
            score = -rank * weight * (1.3 if wanted & set(owners.split()) else 1.0)
            found.append(Passage(title, section, body, guide, url, tier, score))
        found.sort(key=lambda p: p.score, reverse=True)
        chosen, per_page = [], {}
        for (
            passage
        ) in found:  # no more than two passages from one page, so the answer sees more than one view
            if per_page.get(passage.url + passage.title, 0) < 2:
                per_page[passage.url + passage.title] = per_page.get(passage.url + passage.title, 0) + 1
                chosen.append(passage)
            if len(chosen) == limit:
                break
        return chosen

    def unknown_names(self, text: str) -> list[str]:
        """Action and condition key names in text that the Service Authorization Reference does not define."""
        db = self._connect()
        found = []
        for name in dict.fromkeys(
            re.findall(r"(?<![\w/.:-])([a-z][a-z0-9-]{1,40}:[A-Za-z][A-Za-z0-9/_${}-]*)", text)
        ):
            prefix = name.split(":", 1)[0]
            if prefix in ("http", "https", "arn", "ec2-user", "s3-bucket") or name.endswith("-"):
                continue
            exists = db.execute("SELECT 1 FROM names WHERE name = ?", (name.lower(),)).fetchone()
            known_prefix = db.execute(
                "SELECT 1 FROM names WHERE name >= ? AND name < ?", (prefix + ":", prefix + ";")
            ).fetchone()
            if not exists and known_prefix and "$" not in name and "/" not in name:
                found.append(name)
        return found
