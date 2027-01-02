"""How to fix a finding, as far as the assistant goes: it names the AWS page and gives no advice of its own.

A model can cite a real page and still give a fix that does not work. Ours told an analyst to close a public S3
bucket with BlockPublicPolicy, which only stops new policies, so the bucket would have stayed open. Citations
cannot catch that, and a small model does not reliably keep to an instruction not to advise. So the page that
explains a fix comes from the fixed list here, and `without_advice` takes advice out of every answer before
anyone sees it.

`without_advice` knows advice by its wording, and it prefers to take out too much: a lost sentence costs little,
and a wrong fix can leave a bucket open. It reads English only, so it holds back an answer in another language.
It cannot know advice that is worded as a plain fact in words it does not expect.
"""

from __future__ import annotations

import re

_DOCS = "https://docs.aws.amazon.com/"
_EXPOSED = r"(?:is open to the internet|is open to a very wide range of addresses|has a public address|is kept off the internet by its network path only)"
# The title of a finding, and the AWS page that explains the fix. Every address was opened and checked on
# 2027-01-02. The first match counts, and a test checks that no finding is left without a page.
_PAGES = [
    (pattern, title, _DOCS + path)
    for pattern, title, path in (
        # Exposure
        (rf"Database(?: cluster)? {_EXPOSED}", "Working with a DB instance in a VPC", "AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html"),
        (rf"Data warehouse {_EXPOSED}", "Security group settings for an Amazon Redshift cluster", "redshift/latest/mgmt/rs-security-group-public-private.html"),
        (rf".+ {_EXPOSED}", "Configure security group rules", "vpc/latest/userguide/working-with-security-group-rules.html"),
        ("Load balancer faces the internet", "How Elastic Load Balancing works", "elasticloadbalancing/latest/userguide/how-elastic-load-balancing-works.html"),
        ("(?:Internet-facing instance|Instance) allows old metadata requests", "Modify instance metadata options for existing instances", "AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html"),
        ("S3 bucket is public", "Blocking public access to your Amazon S3 storage", "AmazonS3/latest/userguide/access-control-block-public-access.html"),
        ("EBS snapshot is public", "Share an Amazon EBS snapshot with other AWS accounts", "ebs/latest/userguide/ebs-modifying-snapshot-permissions.html"),
        ("Machine image is public", "Share an AMI with specific AWS accounts", "AWSEC2/latest/UserGuide/sharingamis-explicit.html"),
        ("Database snapshot is (?:public|shared with an outside account)", "Stopping snapshot sharing for Amazon RDS", "AmazonRDS/latest/UserGuide/share-snapshot-stop.html"),
        ("Function (?:policy is open to everyone|is shared with an outside account)", "Working with resource-based policies in Lambda", "lambda/latest/dg/access-control-resource-based.html"),
        ("Bucket is shared with an outside account", "Reviewing bucket access using IAM Access Analyzer for S3", "AmazonS3/latest/userguide/access-analyzer.html"),
        (".+ (?:policy is open to everyone|is shared with an outside account)", "AWS JSON policy elements: Principal", "IAM/latest/UserGuide/reference_policies_elements_principal.html"),
        ("Kubernetes API is .+", "Cluster API server endpoint", "eks/latest/userguide/cluster-endpoint.html"),
        ("EBS (?:volume|snapshot) is not encrypted", "Amazon EBS encryption", "ebs/latest/userguide/ebs-encryption.html"),
        ("EFS file system is not encrypted", "Encrypting data at rest in Amazon EFS", "efs/latest/ug/encryption-at-rest.html"),
        ("Database cluster is not encrypted", "Encrypting Amazon Aurora resources", "AmazonRDS/latest/AuroraUserGuide/Overview.Encryption.html"),
        ("Database(?: snapshot)? is not encrypted", "Encrypting Amazon RDS resources", "AmazonRDS/latest/UserGuide/Overview.Encryption.html"),
        ("Data warehouse is not encrypted", "Changing cluster encryption", "redshift/latest/mgmt/changing-cluster-encryption.html"),
        # Identity
        ("Root user has access keys", "Delete access keys for the root user", "IAM/latest/UserGuide/id_root-user_manage_delete-key.html"),
        ("Root user has no MFA", "Multi-factor authentication for AWS account root user", "IAM/latest/UserGuide/enable-mfa-for-root.html"),
        ("(?:User|Administrator) signs in without MFA", "AWS multi-factor authentication in IAM", "IAM/latest/UserGuide/id_credentials_mfa.html"),
        ("User has full administrator access|Custom policy allows every action on every resource", "Security best practices in IAM", "IAM/latest/UserGuide/best-practices.html"),
        ("Access key .+", "Update access keys", "IAM/latest/UserGuide/id-credentials-access-keys-update.html"),
        ("Console password .+", "Manage passwords for IAM users", "IAM/latest/UserGuide/id_credentials_passwords_admin-change-user.html"),
        ("Role has not been used .+", "Delete roles or instance profiles", "IAM/latest/UserGuide/id_roles_manage_delete.html"),
        ("Role trusts any GitHub repository", "Create a role for OpenID Connect federation", "IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html"),
        ("Role can be assumed by any AWS account", "Update a role trust policy", "IAM/latest/UserGuide/id_roles_update-role-trust-policy.html"),
        ("(?:Role|Administrator role) trusts an outside account", "Access to AWS accounts owned by third parties", "IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html"),
        # Visibility
        ("CloudTrail is not recording", "Creating a trail for your AWS account", "awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail.html"),
        ("CloudTrail records only some activity", "Logging management events", "awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html"),
        ("CloudTrail logs are failing to arrive", "Amazon S3 bucket policy for CloudTrail", "awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html"),
        ("Trail log files are not tamper-evident", "Enabling log file integrity validation for CloudTrail", "awscloudtrail/latest/userguide/cloudtrail-log-file-validation-enabling.html"),
        ("GuardDuty is off", "Getting started with GuardDuty", "guardduty/latest/ug/guardduty_settingup.html"),
        ("AWS Config is not recording", "Setting up AWS Config with the console", "config/latest/developerguide/gs-console.html"),
        ("AWS Config records only some resource types", "Recording AWS resources with AWS Config", "config/latest/developerguide/select-resources.html"),
        ("AWS Config is failing to record or deliver", "Permissions for the IAM role assigned to AWS Config", "config/latest/developerguide/iamrole-permissions.html"),
        ("Security Hub is off", "Enabling Security Hub CSPM", "securityhub/latest/userguide/securityhub-settingup.html"),
        ("No Access Analyzer found", "Getting started with IAM Access Analyzer", "IAM/latest/UserGuide/access-analyzer-getting-started.html"),
        ("VPC flow logs are failing to arrive", "Troubleshoot VPC Flow Logs", "vpc/latest/userguide/flow-logs-troubleshooting.html"),
        ("VPC flow logs .+", "Work with flow logs", "vpc/latest/userguide/working-with-flow-logs.html"),
        ("(?:Running|Some running) instances are out of reach of Systems Manager", "Managing EC2 instances with Systems Manager", "systems-manager/latest/userguide/systems-manager-setting-up-ec2.html"),
        ("Public bucket has no access logs", "Enabling Amazon S3 server access logging", "AmazonS3/latest/userguide/enable-server-access-logging.html"),
        ("Kubernetes audit logs are off", "Send control plane logs to CloudWatch Logs", "eks/latest/userguide/control-plane-logs.html"),
    )
]  # fmt: skip


def fix_page(finding_title: str) -> dict | None:
    """The AWS page that explains how to fix a finding with this title."""
    for pattern, title, url in _PAGES:
        if re.fullmatch(pattern, finding_title):
            return {"title": title, "url": url}
    return None


# --- Taking advice out of an answer ---------------------------------------------------------------

# Verbs that change or check a setting, as an instruction uses them.
_VERBS = (
    "activate|add|address|adjust|allow|apply|ask|assign|attach|audit|avoid|block|change|check|choose|"
    "click|close|configure|confirm|consider|contact|convert|copy|correct|create|cut|deactivate|decide|"
    "define|delete|deny|deploy|detach|disable|discuss|edit|enable|encrypt|enforce|engage|ensure|escalate|"
    "evaluate|examine|execute|find|fix|focus|follow|get|give|grant|handle|harden|identify|implement|"
    "inform|inspect|install|investigate|isolate|keep|launch|leave|limit|lock|look|make|migrate|modify|"
    "monitor|move|narrow|navigate|notify|opt|patch|place|prevent|prioritize|protect|pull|put|reach|"
    "rebuild|redeploy|reduce|refer|remove|rename|replace|replicate|require|reset|resolve|restore|"
    "restrict|review|revoke|rotate|run|schedule|scope|secure|see|select|send|set|shut|sort|specify|split|"
    "start|stop|store|swap|switch|tackle|take|talk|tell|tighten|treat|try|turn|undo|unshare|update|"
    "upgrade|use|validate|verify|wait"
)
_VERB_ING = (
    "activating|adding|adjusting|applying|attaching|blocking|changing|closing|configuring|converting|copying|"
    "creating|deactivating|defining|deleting|denying|deploying|detaching|disabling|editing|enabling|encrypting|"
    "enforcing|granting|implementing|installing|limiting|making|migrating|modifying|moving|placing|putting|"
    "reducing|removing|replacing|replicating|requiring|restoring|restricting|revoking|rotating|running|scoping|"
    "selecting|setting|specifying|stopping|switching|tightening|turning|updating|upgrading|using"
)
_DONE = (
    "addressed|blocked|changed|closed|corrected|deactivated|deleted|disabled|enabled|encrypted|fixed|hardened|"
    "limited|locked|made private|mitigated|modified|prevented|protected|reduced|remediated|removed|resolved|"
    "restricted|revoked|rotated|secured|set to|solved|stopped|turned (?:on|off)|updated"
)
_LEAD = r"(?:(?:and|also|then|next|now|first|second|third|finally|lastly|instead|please|immediately|simply|just|always|never|do not|don't|otherwise|alternatively|additionally|for example|step \d+)[,:]?\s+)*"
# What only someone who repairs a setting does. "To copy" and "to delete" are not here: an attacker does those too.
_REPAIRS = (
    "address|block|close|configure|correct|disable|enable|encrypt|enforce|fix|harden|limit|lock|make|prevent|protect|"
    "resolve|restrict|revoke|rotate|secure|solve|tighten|turn"
)
# Each of these makes a sentence advice, wherever it stands in the sentence.
_ADVICE = re.compile(
    r"\b(?:should|must|ought|shall|have to|has to|needs?|needed|wants?|had better|no longer|once)\b"
    r"|\b(?:better|best|safer|safest|simplest|easiest|option|options|approach|alternative)\b"
    r"|\b(?:recommend|advis[ei]|suggest|best practice|make sure|be sure|ensure|consider|important to|advisable)"
    r"|\b(?:fix|remed[iy]|mitigat|workaround|harden|correct(?:ive|ion)|solution|(?:first|next|final) steps?|action items?)"
    rf"|\b(?:you|we|one|an? (?:administrator|analyst|owner)) (?:can|could|may|might|will|would|want to)\b.*\b(?:{_VERBS})\b"
    rf"|\b(?:can|could|may|might|will|would) (?:then |also |only )?be (?:{_DONE})\b"
    rf"|\b(?:by|through|after|before|without|try|requires?|involves?|means) (?:\w+ )?(?:{_VERB_ING})\b"
    rf"|\bto (?:{_VERBS})\b[^.]*,"
    rf"|\b(?:is|are|be|was) to (?:{_VERBS})\b"
    rf"|\bto (?:{_REPAIRS})\b"
    # What a setting achieves, which is how a wrong fix reads as a fact: "BlockPublicPolicy stops public access".
    # What it does not achieve is no fix: "A key policy cannot restrict access".
    r"|(?<!not )(?<!n't )\b(?:prevents?|stops?|closes?|blocks?|restricts?|revokes?|secures?|protects?|eliminates?)\b"
    rf"|,\s*{_LEAD}(?:{_VERBS})\b"
    r"|\b(?:how|way|ways|steps?) to\b"
    r"|\b\w+\s*[=:]\s*[\"'`]?(?:true|false|required|enabled|disabled)\b"
    r"|\baws\s+[a-z0-9-]+\s+[a-z]+-[a-z-]+|(?<!\w)--[a-z][a-z-]+",
    re.IGNORECASE,
)
# These make it advice where the sentence begins: an instruction, or "Turning on X stops ...".
_INSTRUCTION = re.compile(rf"{_LEAD}(?:(?:{_VERBS})\b(?!-)|(?:{_VERB_ING})\b|(?:open|go to|sign in|log in)\b (?!to the internet))", re.IGNORECASE)  # fmt: skip
# Names of AWS settings that start like an instruction. They are facts: "Block Public Access is off".
_NAMED = re.compile(
    r"\b(?:Block Public Access|Block public access|Access Analyzer|Run Command|Change Manager)\b"
)
_HEADING = re.compile(r"^(?:#{1,6}\s+.*|\*\*[^*]+\*\*:?|[A-Z][^.:]{2,60}:)$")
_ADVICE_HEADING = re.compile(r"\b(?:what to do|what (?:you|to) |how to|do next|actions?|steps?|remed|fix|mitigat|recommend|solution|advice|guidance|best practice|prevent)", re.IGNORECASE)  # fmt: skip
_LABEL = re.compile(r"^(\*\*[^*]{2,60}\*\*:?|\*\*[^*]{2,60}:\*\*)\s*")
_BULLET = re.compile(r"^(\s*(?:[-*•]|\d+[.)])\s+)")
_SENTENCE = re.compile(r"(?<=[.!?;])((?:\s*\[[SD]\d+(?:,\s*[SD]\d+)*\])*[.]?)\s+(?=[\"'“`*(\[A-Z0-9])")
_WORD = re.compile(r"[^\W\d_]{1,}")
_ENGLISH = frozenset(
    "the a an of to in is are was were be been it its this that these those and or not no on for from with by as at "
    "has have had can which who any all so if does do you your there because".split()
)


def _is_advice(sentence: str) -> bool:
    plain = _NAMED.sub("It", re.sub(r"[*`]", "", sentence)).strip(" \t\"'“”(")
    return bool(_ADVICE.search(plain) or _INSTRUCTION.match(plain))


def _sentences(text: str) -> list[str]:
    """The sentences of one line, each with the source marks that follow it."""
    return [part for part in _SENTENCE.sub(lambda m: m[1] + "\n", text).split("\n") if part.strip()]


def _is_english(text: str) -> bool:
    words = [word.lower() for word in _WORD.findall(text)]
    return len(words) < 12 or sum(word in _ENGLISH for word in words) >= len(words) * 0.15


def without_advice(answer: str) -> tuple[str, int]:
    """An answer without its advice on what to do, and how many pieces were taken out."""
    if not _is_english(answer):
        return "", 1
    kept: list[str] = []
    taken, skipping, in_code = 0, False, False
    for line in answer.split("\n"):
        text = line.strip()
        if text.startswith("```"):  # commands and settings, which are advice whatever they say
            taken += not in_code
            in_code = not in_code
            continue
        if in_code:
            continue
        if not text:
            kept.append("")
            continue
        bullet = _BULLET.match(line)
        rest = line[bullet.end() :] if bullet else text
        if _HEADING.match(text) and not bullet:
            skipping = bool(_ADVICE_HEADING.search(text))
            taken += skipping
            if not skipping:
                kept.append(line)
            continue
        label = _LABEL.match(rest)
        if label and ":" not in label[1] and not _ADVICE_HEADING.search(label[1]):
            label = None  # words in bold that begin a sentence
        if label:  # "**What to do:** ..." heads its own line, and the lines under it
            skipping = bool(_ADVICE_HEADING.search(label[1]))
            taken += skipping
        if skipping:
            continue
        body = rest[label.end() :] if label else rest
        sentences = _sentences(body)
        fine = [sentence for sentence in sentences if not _is_advice(sentence)]
        taken += len(sentences) - len(fine)
        if fine or not sentences:
            kept.append((bullet[1] if bullet else "") + (label[0] if label else "") + " ".join(fine))
    return _tidy(kept), taken


def _tidy(lines: list[str]) -> str:
    """The lines without headings that have nothing left under them, and without runs of blank lines."""
    kept: list[str] = []
    for line in reversed(lines):
        below = next((other for other in reversed(kept) if other.strip()), "")
        if _HEADING.match(line.strip()) and (not below or _HEADING.match(below.strip())):
            continue
        if line.strip() or (kept and kept[-1].strip()):
            kept.append(line)
    return "\n".join(reversed(kept)).strip()
