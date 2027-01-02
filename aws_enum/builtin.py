"""The built-in assistant: explains a finding by fixed rules, with no AI model.

It reads the scan records that a model would be shown and says what they hold in a fixed order: what the scan
found, why it matters for this asset, what to do, and which AWS documentation matches. Nothing is generated. One
scan always gives the same words, and no model, download, container or network is needed.

It does not answer a question in the analyst's own words. For that, assistant.py shows what matches the
question and says that a model is needed.

Every name, tag and description in a scan was written in an AWS account, perhaps by someone else. So an
explanation is sections of lines, each with the sources it rests on, and the page shows a line as plain text.
Text from a scan has no markup to imitate and cannot pose as a source.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING

from .model import REACH_CHECKED

if TYPE_CHECKING:
    from .assistant import Record
    from .docs import Passage

_FENCE = re.compile(r"```.*?(?:```|\Z)", re.S)
_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_EMPHASIS = re.compile(r"(\*\*|`)(.+?)\1|(?<![\w*])\*(?=\S)([^*]+?)(?<=\S)\*(?![\w*])")
_ESCAPE = re.compile(r"\\([_*`\[\]<>#])")
_LINE_START = re.compile(r"^\s*(?:#{1,6}|[+*-]|\d+\.)\s+", re.M)


def some(items, most: int = 6) -> str:
    """The first few of a list as words, and how many more there are."""
    items = [str(item) for item in (items if isinstance(items, list) else [items])]
    return ", ".join(items[:most]) + (f" and {len(items) - most} more" if len(items) > most else "")


def excerpt(text: str, limit: int) -> str:
    """The start of a documentation passage as plain words: without code blocks, link targets, emphasis marks
    or line breaks, and ending with a sentence where one ends in the second half."""
    plain = _LINK.sub(r"\1", _LINE_START.sub("", _FENCE.sub(" ", text)))
    for _ in range(2):  # bold around code is two layers
        plain = _EMPHASIS.sub(lambda m: m[2] or m[3], plain)
    plain = " ".join(_ESCAPE.sub(r"\1", plain).split())
    if len(plain) <= limit:
        return plain
    cut = plain[:limit]
    end = cut.rfind(". ")
    return cut[: end + 1] if end >= limit // 2 else cut.rsplit(" ", 1)[0] + "…"


def _line(text: str, *sources: str) -> dict:
    return {"text": text, "cites": list(sources)}


def _telling(asset: dict) -> Iterator[str]:
    """What the scan recorded about an asset that raises or lowers the stakes of a finding on it.

    Each rule reads a detail by the name the collectors give it, whatever the type of the asset, and says
    nothing when the detail is absent or unknown. What the scan reports as a finding of its own is left out:
    the explanation lists the other findings on the asset.
    """
    kind, facing = asset.get("type", "asset"), asset.get("internet_facing")
    details, tags = asset.get("details") or {}, asset.get("tags") or {}
    if facing == "yes":
        ports = f", on {details['reachable_ports']}" if details.get("reachable_ports") else ""
        yield f"This {kind} is internet-facing: people outside your accounts can reach it{ports}."
    elif facing == "could not tell":
        yield f"The scan could not tell whether this {kind} is internet-facing."
    elif kind in REACH_CHECKED:  # for any other type, "no" only means that nothing was checked
        yield f"This {kind} is not internet-facing."
    if profile := details.get("instance_profile"):
        yield f"It runs with the instance profile {profile}, so software on it can use that role's permissions."
    if role := details.get("role"):
        yield f"It runs with the role {role}, so its code can use that role's permissions."
    if details.get("administrator") is True:
        yield "It is an administrator: it has full control of the account."
    if isinstance(keys := details.get("access_keys"), list):
        yield f"Its access keys: {some(keys, 3)}."
    if trusted := details.get("trusted_by"):
        yield f"It can be assumed by {some(trusted)}."
    if isinstance(holder := details.get("attached_to"), (str, list)):
        yield f"It is attached to {some(holder)}."
    if (
        details.get("access_logs_to") == "off" and facing != "yes"
    ):  # a public bucket without logs is a finding
        yield "S3 access logs are off for it, so they would not show who read or changed its files."
    if names := details.get("environment_variable_names"):
        yield f"Its environment has variables named {some(names)}. The scan does not read their values."
    if "systems_manager_online" in details:
        yield (
            "Systems Manager reaches this host, so you can look inside it without opening a port."
            if details["systems_manager_online"]
            else "Systems Manager does not reach this host, so looking inside it needs another way in."
        )
    if description := details.get("description"):
        yield f"Its description says: {description}"
    if labels := [f"{key}={value}" for key, value in tags.items() if key != "Name"]:
        yield f"Its tags: {some(labels)}."


def _place(finding: dict, asset: dict | None, account: dict | None) -> str:
    """Where a finding is, as the end of a sentence."""
    named = f"{account.get('name') or account['id']} ({account['id']})" if account else finding.get("account")
    region = finding.get("region", "")
    region = f", in region {region}" if region not in ("", "global", "multiple") else ""
    if asset:
        return f"on the {asset.get('type', 'asset')} {asset.get('name') or asset.get('id')}, in account {named}{region}"
    return f"for the whole of account {named}{region}"


def explain(records: list[Record], passages: list[Passage]) -> list[dict]:
    """Explain the finding that the records begin with.

    Returns sections, each a title and lines, and each line its text and the sources it rests on. Sources are
    named as the page numbers them: S1 for the first record, D1 for the first passage.
    """
    (mark, first), *rest = [(f"S{n}", record) for n, record in enumerate(records, 1)]
    finding = first.body
    same_asset = [(m, r.body) for m, r in rest if first.asset and r.asset == first.asset]
    asset_mark, asset = next(((m, b) for m, b in same_asset if b["kind"] == "asset"), ("", None))
    others = [(m, b) for m, b in same_asset if b["kind"] == "finding"]
    same_account = [
        (m, r) for m, r in rest if finding["account"] in (r.body.get("account"), r.body.get("id"))
    ]
    account_mark, account = next(
        ((m, r.body) for m, r in same_account if r.body["kind"] == "account"), ("", None)
    )
    log_gaps = [
        (m, r.body)
        for m, r in same_account
        if r.body["kind"] == "finding" and not r.asset and r.body["category"] == "visibility"
    ]
    it = f"this {asset.get('type', 'asset')}" if asset else "this account"

    found = [
        _line(
            f"A {finding['severity']} finding about {finding['category']}, {_place(finding, asset, account)}.",
            *filter(None, (mark, asset_mark, account_mark)),
        ),
        _line(finding["detail"], mark),
    ]
    if several := finding.get("in_this_scan"):
        found.append(_line(several, mark))

    matters = []
    if asset:
        matters += [_line(text, asset_mark) for text in _telling(asset)]
    elif account:
        count, facing = account["assets"], account["internet_facing_assets"]
        text = f"The scan lists {count} assets in this account, {facing or 'none'} of them internet-facing."
        matters.append(_line(text, account_mark))
    matters += [_line(f"Also found on {it}: {b['title']} ({b['severity']}).", m) for m, b in others]
    matters += [_line(f"Log gap in this account: {b['title']}. {b['detail']}", m) for m, b in log_gaps]

    to_do = [_line(finding["next_step"], mark)]
    to_do += [_line(f"For “{b['title']}” on {it}: {b['next_step']}", m) for m, b in others]
    to_do.append(_line("Then scan again. This finding should no longer be listed."))

    documented = [
        _line(f"{p.title} ({p.guide}): {excerpt(p.text, 260)}", f"D{n}") for n, p in enumerate(passages, 1)
    ]
    sections = (
        ("What the scan found", found),
        ("Why it matters here", matters),
        ("What to do", to_do),
        ("AWS documentation that matches", documented),
    )
    return [{"title": title, "lines": lines} for title, lines in sections if lines]
