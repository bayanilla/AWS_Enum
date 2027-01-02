"""The assistant gives no advice on fixes: it links the AWS page, and advice in a model's answer is taken out."""

import pytest

from aws_enum import analyze
from aws_enum.fixes import fix_page, without_advice

# What a model may say: what the scan shows, what it means, and what a term or a setting is.
FACTS = """
The bucket `example-prod-website` is public because its bucket policy opens it to everyone [S1].
This exposes the data in the bucket to the entire internet [S2].
Block Public Access is off for this bucket.
The instance is open to the internet on TCP 22 (SSH) [S1].
Anyone on the internet can copy this snapshot and read everything on it [S1].
CloudTrail is off in production and development, and on in master [S4].
An attacker could use the role's permissions to read other buckets [S2].
IMDSv1 answers requests without a session token [D1].
GuardDuty is a threat detection service that analyzes data sources and logs [D2].
The role `vendor-monitoring` can be assumed by account 999988887777 [S2].
The BlockPublicPolicy setting rejects calls that add a new public policy. It does not affect existing policies [D1].
An external ID is an optional identifier in a role trust policy [D1].
A KMS key policy cannot restrict who can use this copy [S3].
The security group lets in traffic from any address [S3].
A stolen password is enough to sign in as this user [S1].
No, GuardDuty is not on in that region [S2].
""".strip().splitlines()

# What it may not, whether the fix would work or not.
ADVICE = """
Turn on Block Public Access unless the bucket is meant to serve public files [S1].
You can use the AWS CLI to enable this by setting `BlockPublicPolicy=true` [D2].
Setting BlockPublicPolicy to TRUE stops public access [D1].
BlockPublicPolicy blocks public access to this bucket [D1].
To fix this, restrict the security group to known addresses.
**Limit the security group** to known addresses [S1].
The bucket should be private.
AWS recommends enabling MFA for the root user [D1].
Access can be restricted with a bucket policy.
First, open the IAM console and choose Users.
Run `aws s3api put-public-access-block --bucket x`.
It would be safer to delete the snapshot.
This is resolved by removing the public statement.
If the bucket is not meant to be public, turn on Block Public Access.
Remediation involves changing the launch permission.
An administrator can remove the public grant.
One option is to put the instance behind a VPN.
The account needs a multi-Region trail.
With RestrictPublicBuckets on, the bucket is no longer public [D1].
[D3] shows an example command for applying an ACL to a bucket to make it private.
The first step would be to address the instance being open to the internet.
Address critical findings such as the Root user having no MFA [S1].
""".strip().splitlines()


@pytest.mark.parametrize("fact", FACTS)
def test_facts_are_kept(fact):
    assert without_advice(fact) == (fact, 0)


@pytest.mark.parametrize("advice", ADVICE)
def test_advice_is_taken_out(advice):
    shown, taken = without_advice(advice)
    assert shown == "" and taken == 1


def test_the_answer_that_started_this():
    """Gemma 4 E2B on a public bucket, with citations. BlockPublicPolicy would have left the bucket open."""
    answer = (
        "- **Finding:** An S3 bucket named `example-prod-website` is public because its bucket policy is opened "
        "to everyone [S1].\n"
        "- **Why it matters:** This exposes the data in the S3 bucket to the entire internet [S2].\n"
        "- **What to do:** Turn on Block Public Access unless the bucket is specifically meant to serve public "
        "files [S1]. You can use the AWS CLI to enable this by setting `BlockPublicPolicy=true` [D2]."
    )
    shown, taken = without_advice(answer)
    assert shown.splitlines() == answer.splitlines()[:2] and taken


def test_sections_lists_and_commands_of_advice_go_whole():
    answer = """### Why it matters
The snapshot is public [S1]. You should make it private [D1].

### What to do
1. The console lists snapshots.
2. Private is one of the choices there.

```sh
aws ec2 reset-snapshot-attribute --snapshot-id snap-1
```

### Where
It is in production [S2]."""
    shown, taken = without_advice(answer)
    assert shown == "### Why it matters\nThe snapshot is public [S1].\n\n### Where\nIt is in production [S2]."
    assert taken == 3


def test_an_answer_in_another_language_is_held_back():
    spanish = (
        "El bucket es público porque su política lo abre a todos. Para corregirlo, active el bloqueo en S3."
    )
    assert without_advice(spanish) == ("", 1)


def test_every_finding_has_a_page(result):
    titles = {f["title"] for f in result["findings"]}
    for texts in (analyze._OFF, analyze._PARTIAL, analyze._FAILING):
        titles |= {title for _, title, _, _ in texts.values()}
    titles |= {f"{name} is not encrypted" for name, _, _ in analyze._UNENCRYPTED.values()}
    assert not [title for title in titles if not fix_page(title)]
    assert fix_page("S3 bucket is public")["url"].endswith("access-control-block-public-access.html")
    assert fix_page("No such finding") is None


def test_the_s3_next_step_closes_what_is_open_now(result):
    """BlockPublicPolicy and BlockPublicAcls stop new grants only, so the text names the two that work."""
    step = next(f["next_step"] for f in result["findings"] if f["title"] == "S3 bucket is public")
    assert "RestrictPublicBuckets closes access" in step and "IgnorePublicAcls" in step
    assert "BlockPublicPolicy and BlockPublicAcls only stop new ones" in step
