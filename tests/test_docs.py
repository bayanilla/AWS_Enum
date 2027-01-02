import gzip
import json

import pytest

from aws_enum import docs

GUIDE = "IAM/latest/UserGuide"
BASE = f"{docs.DOCS}{GUIDE}/"

LLMS = f"""# AWS Identity and Access Management User Guide

- [Grant a user permissions to pass a role]({BASE}id_roles_use_passrole.md): PassRole.
- [Security groups]({BASE}security-groups.md)
- [Complete guide (single file)]({BASE}full.md)
- [Grant a user permissions to pass a role]({BASE}id_roles_use_passrole.md): listed twice.
"""

PASSROLE = """

# Grant a user permissions to pass a role to an AWS service

To configure many AWS services, you must *pass* an IAM role to the service. This allows the service to assume \
the role later and perform actions on your behalf.

## Example

<a name="example-1"></a>

To allow a user to pass a role, grant the `iam:PassRole` permission to the user. Filter it with the \
`iam:PassedToService` condition key so that the role can only go to one service.

------
#### [ Bash ]

```
aws iam pass-role --this-is-an-sdk-example-that-should-not-be-indexed
```
"""

SECURITY_GROUPS = """# Security groups

A security group controls the traffic that is allowed to reach and leave the resources that it is associated \
with. An inbound rule from 0.0.0.0/0 lets anyone on the internet connect to that port.
"""

SERVICE = {
    "Name": "iam",
    "ServiceName": "IAM",
    "Actions": [
        {
            "Name": "PassRole",
            "ActionConditionKeys": ["iam:AssociatedResourceArn", "iam:PassedToService"],
            "Annotations": {"Properties": {"IsWrite": True}},
            "Resources": [{"Name": "role"}],
        },
        {"Name": "ListRoles", "Annotations": {"Properties": {"IsList": True}}, "Resources": []},
    ],
    "ConditionKeys": [{"Name": "iam:PassedToService"}, {"Name": "iam:AssociatedResourceArn"}],
}

FILES = {
    f"{BASE}llms.txt": LLMS,
    f"{BASE}id_roles_use_passrole.md": PASSROLE,
    f"{BASE}security-groups.md": SECURITY_GROUPS,
    f"{docs.DOCS}service-authorization/latest/reference/llms.txt": (
        f"- [AWS Identity and Access Management (IAM) (iam)]({docs.DOCS}service-authorization/latest/reference/list_iam.md)"
    ),
    docs.SERVICE_REFERENCE: json.dumps(
        [{"service": "iam", "serviceName": "IAM", "url": f"{docs.SERVICE_REFERENCE}v1/iam/iam.json"}]
    ),
    f"{docs.SERVICE_REFERENCE}v1/iam/iam.json": json.dumps(SERVICE),
    f"{docs.SERVICE_REFERENCE}v1/global-condition-keys.json": json.dumps(
        [{"Name": "aws:PrincipalOrgID", "Description": "Filters by organization.", "DocPage": "/IAM/x.html"}]
    ),
}


def fake_get(url):
    if url not in FILES:
        raise docs.DocsError(f"{url} answered 404")
    return FILES[url]


@pytest.fixture(scope="module")
def index(tmp_path_factory, monkeypatch_module):
    monkeypatch_module.setattr(docs, "CORE_GUIDES", ((GUIDE, ("iam",)), ("missing/latest/guide", ())))
    path = tmp_path_factory.mktemp("docs") / "aws-docs.sqlite"
    meta = docs.build(path, get=fake_get, workers=2)
    assert meta["pages"] == "2"
    assert meta["skipped"] == "1"  # the missing guide, reported and skipped instead of stopping the build
    assert meta["actions"] == "2"
    assert "CC BY-SA 4.0" in meta["license"]
    return docs.Index(path)


@pytest.fixture(scope="module")
def monkeypatch_module():
    with pytest.MonkeyPatch.context() as patch:
        yield patch


def test_page_links_skip_repeats_and_the_single_file_copy():
    links = docs.page_links(LLMS)
    assert [url.rsplit("/", 1)[1] for _, url in links] == ["id_roles_use_passrole.md", "security-groups.md"]


def test_passages_drop_anchors_and_code_tabs():
    found = docs.passages(PASSROLE, "Pass a role")
    text = "\n".join(body for _, body in found)
    assert [section for section, _ in found] == [
        "Grant a user permissions to pass a role to an AWS service",
        "Example",
    ]
    assert "<a name" not in text
    assert "sdk-example" not in text


def test_long_sections_are_split():
    paragraphs = "\n\n".join(f"Paragraph {n} " + "word " * 80 for n in range(12))
    found = docs.passages(f"# Long\n\n{paragraphs}", "Long")
    assert len(found) > 2
    assert all(len(body) <= docs.PASSAGE_CHARS * 2 for _, body in found)


def test_search_finds_the_page_and_the_named_action(index):
    top = index.search("What does iam:PassRole allow?", services={"iam"})
    assert top[0].title == "iam:PassRole"
    assert top[0].url.endswith("list_iam.html")
    assert any(p.url == f"{BASE}id_roles_use_passrole.html" for p in top)


def test_search_prefers_passages_with_every_word(index):
    top = index.search("security group inbound rule internet")
    assert top[0].title == "Security groups"


def test_search_of_only_common_words_finds_nothing(index):
    assert index.search("what is this and how do I use it") == []


def test_unknown_names_are_flagged(index):
    text = "Grant iam:PassRole with aws:PrincipalOrgID and iam:PassedToService, not iam:PassRoles. See https://x.y"
    assert index.unknown_names(text) == ["iam:PassRoles"]


def test_install_a_compressed_release_file(index, tmp_path):
    packed = tmp_path / "aws-docs-core.sqlite.gz"
    packed.write_bytes(gzip.compress(index.path.read_bytes()))
    installed = docs.install(packed, tmp_path / "installed" / "aws-docs.sqlite")
    assert docs.Index(installed).info()["pack"] == "core"


def test_install_refuses_a_file_that_is_not_an_index(tmp_path):
    bogus = tmp_path / "bogus.sqlite"
    bogus.write_text("not a database")
    with pytest.raises(docs.DocsError):
        docs.install(bogus, tmp_path / "out.sqlite")
    assert not (tmp_path / "out.sqlite").exists()


def test_missing_index_says_so(tmp_path):
    with pytest.raises(docs.DocsError, match="not installed"):
        docs.Index(tmp_path / "nothing.sqlite").search("iam")


def test_the_shipped_index_installs_once(index, tmp_path):
    folder = tmp_path / "docs-index"
    folder.mkdir()
    (folder / "aws-docs-core.sqlite.gz").write_bytes(gzip.compress(index.path.read_bytes()))
    target = tmp_path / "home" / "aws-docs.sqlite"
    assert docs.install_shipped(folder, target) == target
    assert docs.Index(target).search("iam:PassRole")
    assert docs.install_shipped(folder, target) is None  # same file, nothing to do
    assert docs.install_shipped(tmp_path / "empty", target) is None
