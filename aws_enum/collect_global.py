"""Collectors that run once per account: identity, S3, CloudFront and DNS."""

from __future__ import annotations

from datetime import datetime, timezone

from . import policy
from .context import Context, text

GLOBAL: dict[str, object] = {}
OLD_KEY_DAYS = 90
UNUSED_DAYS = 90
_EVERYONE = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)


def _unused(created: datetime, last_used: datetime | None) -> bool:
    """Old enough to have been used, and not used recently."""
    now = datetime.now(timezone.utc)
    return (now - created).days > UNUSED_DAYS and (last_used is None or (now - last_used).days > UNUSED_DAYS)


def _since(last_used: datetime | None) -> str:
    return f"last used {last_used:%Y-%m-%d}" if last_used else "no recorded use"


def collector(service: str, label: str):
    def register(function):
        GLOBAL[label] = function
        function.service = service
        return function

    return register


@collector("iam", "Root user")
def root_user(ctx: Context):
    summary = ctx.client("iam").get_account_summary()["SummaryMap"]
    if summary.get("AccountAccessKeysPresent"):
        ctx.finding(
            "critical",
            "identity",
            "Root user has access keys",
            "These keys have full control of the account and cannot be limited.",
            "Delete the root access keys and use roles instead.",
        )
    # Member accounts can have their root password removed centrally. MFA is then not needed.
    has_password = summary.get("AccountPasswordPresent", 1)
    if has_password and not summary.get("AccountMFAEnabled"):
        ctx.finding(
            "critical",
            "identity",
            "Root user has no MFA",
            "Anyone with the root password has full control of the account.",
            "Turn on MFA for the root user, or remove root credentials from member accounts.",
        )


@collector("iam", "IAM users and roles")
def identities(ctx: Context):
    client = ctx.client("iam")
    users, roles, groups, policies = [], [], {}, []
    filters = ["User", "Role", "Group", "LocalManagedPolicy"]
    for page in client.get_paginator("get_account_authorization_details").paginate(Filter=filters):
        users += page.get("UserDetailList", [])
        roles += page.get("RoleDetailList", [])
        groups.update({g["GroupName"]: g for g in page.get("GroupDetailList", [])})
        policies += page.get("Policies", [])

    admin_policies = {f"arn:{ctx.partition}:iam::aws:policy/AdministratorAccess"}
    for p in policies:
        current = next((v for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), {})
        if policy.grants_admin(current.get("Document")):
            admin_policies.add(p["Arn"])
        asset = ctx.asset(
            "iam",
            "policy",
            p.get("PolicyName") or p["Arn"].split("/")[-1],
            arn=p["Arn"],
            created=p.get("CreateDate"),
            details={"attached_to": p.get("AttachmentCount"), "administrator": p["Arn"] in admin_policies},
        )
        if p["Arn"] in admin_policies:
            attached = p.get("AttachmentCount") or 0
            ctx.finding(
                "medium" if attached else "low",
                "identity",
                "Custom policy allows every action on every resource",
                f'It grants "*" on "*" and is attached to {attached} '
                f"{'user, group or role' if attached == 1 else 'users, groups or roles'}. "
                "Anyone it is attached to has full control of the account.",
                "Use the AWS managed AdministratorAccess policy for the few who need it, "
                "and give everyone else only the actions their work needs.",
                asset,
            )

    def is_admin(identity: dict, inline_key: str) -> bool:
        attached = {a["PolicyArn"] for a in identity.get("AttachedManagedPolicies", [])}
        inline = identity.get(inline_key, [])
        return bool(attached & admin_policies) or any(
            policy.grants_admin(i["PolicyDocument"]) for i in inline
        )

    _, listed = ctx.attempt("IAM console sign-ins", lambda: list(ctx.pages(client, "list_users", "Users")))
    # None means the list could not be read, which is not the same as never signed in.
    sign_ins = None if listed is None else {u["UserName"]: u.get("PasswordLastUsed") for u in listed}
    for u in users:
        admin = is_admin(u, "UserPolicyList") or any(
            is_admin(groups[g], "GroupPolicyList") for g in u.get("GroupList", []) if g in groups
        )
        _user(ctx, client, u, admin, sign_ins)
    for r in roles:
        _role(ctx, r, is_admin(r, "RolePolicyList"))


def _user(ctx: Context, client, user: dict, admin: bool, sign_ins: dict | None):
    name = user["UserName"]
    keys_ok, keys = ctx.attempt(
        "IAM access keys",
        lambda: list(ctx.pages(client, "list_access_keys", "AccessKeyMetadata", UserName=name)),
    )
    login_ok, login = ctx.attempt(
        "IAM console passwords", lambda: client.get_login_profile(UserName=name), absent=("NoSuchEntity",)
    )
    mfa_ok, mfa = ctx.attempt(
        "IAM MFA devices",
        lambda: list(ctx.pages(client, "list_mfa_devices", "MFADevices", UserName=name)),
    )
    now = datetime.now(timezone.utc)
    described, old, unused = [], [], []
    for k in keys or []:
        key_id, age = k["AccessKeyId"], (now - k["CreateDate"]).days
        _, used = ctx.attempt(
            "IAM access key last use",
            lambda key_id=key_id: client.get_access_key_last_used(AccessKeyId=key_id),
        )
        last = ((used or {}).get("AccessKeyLastUsed") or {}).get("LastUsedDate")
        last_text = _since(last) if used else "last use unknown"
        described.append(f"{key_id} ({k['Status']}, {age} days old, {last_text})")
        if k["Status"] == "Active" and used and _unused(k["CreateDate"], last):
            unused.append(key_id)  # removing it is better advice than rotating it
        elif k["Status"] == "Active" and age > OLD_KEY_DAYS:
            old.append(key_id)
    asset = ctx.asset(
        "iam",
        "user",
        name,
        arn=user["Arn"],
        tags=user.get("Tags"),
        created=user.get("CreateDate"),
        details={
            "administrator": admin,
            "console_password": bool(login) if login_ok else "unknown",
            "mfa": bool(mfa) if mfa_ok else "unknown",
            "last_sign_in": "unknown" if sign_ins is None else text(sign_ins.get(name)) or "no recorded use",
            "access_keys": described if keys_ok else "unknown",
            "groups": user.get("GroupList"),
        },
    )
    if login and mfa_ok and not mfa:
        ctx.finding(
            "high" if admin else "medium",
            "identity",
            "Administrator signs in without MFA" if admin else "User signs in without MFA",
            "A stolen password is enough to sign in to the console as this user.",
            "Require MFA, or move the person to single sign-on.",
            asset,
        )
    active = any(k["Status"] == "Active" for k in keys or [])
    if admin and (login or active or not (keys_ok and login_ok)):  # skip only users known to have no way in
        ctx.finding(
            "medium",
            "identity",
            "User has full administrator access",
            "This user's password or access keys alone give full control of the account, and they do not expire.",
            "Administer through single sign-on or a role, and limit the user to what its job needs.",
            asset,
        )
    if unused:
        ctx.finding(
            "medium" if admin else "low",
            "identity",
            f"Access key has not been used in {UNUSED_DAYS} days",
            f"Active keys nobody seems to need: {', '.join(unused)}.",
            "Deactivate the key, then delete it once you are sure nothing breaks.",
            asset,
        )
    if login and sign_ins is not None and _unused(login["LoginProfile"]["CreateDate"], sign_ins.get(name)):
        ctx.finding(
            "medium" if admin else "low",
            "identity",
            f"Console password has not been used in {UNUSED_DAYS} days",
            f"Console sign-in for this user: {_since(sign_ins.get(name))}.",
            "Remove the password, or the user if nothing else needs it.",
            asset,
        )
    if old:
        ctx.finding(
            "medium" if admin else "low",
            "identity",
            f"Access key is older than {OLD_KEY_DAYS} days",
            f"Active long-lived keys: {', '.join(old)}.",
            "Rotate the key, or replace it with a role.",
            asset,
        )


def _managed_by_aws(role: dict) -> bool:
    """Whether AWS looks after the role, so that it is not the person's to remove.

    These are service-linked roles, single sign-on roles, and those that AWS puts in newer accounts. Anyone can
    create a role under /managed/, so those need the name that AWS gives them too.
    """
    path = role.get("Path", "")
    return path.startswith(("/aws-service-role/", "/aws-reserved/")) or (
        path == "/managed/" and role["RoleName"].startswith("AWSManaged")
    )


def _role(ctx: Context, role: dict, admin: bool):
    trust = role.get("AssumeRolePolicyDocument")
    last_used = (role.get("RoleLastUsed") or {}).get("LastUsedDate")
    outside = policy.external_accounts(trust, ctx.known_accounts)
    principals = set()
    for statement in policy.allow_statements(trust):
        principal = statement.get("Principal")
        groups = principal.values() if isinstance(principal, dict) else [principal]
        principals |= {p for g in groups for p in policy.as_list(g)}
    linked = role.get("Path", "").startswith("/aws-service-role/")
    asset = ctx.asset(
        "iam",
        "service-linked role" if linked else "role",
        role["RoleName"],
        arn=role["Arn"],
        tags=role.get("Tags"),
        created=role.get("CreateDate"),
        details={
            "administrator": admin,
            "trusted_by": sorted(principals),
            "last_used": text(last_used) or "no recorded use",
            "outside_accounts": outside,
        },
    )
    if policy.public_statements(trust):
        asset.public = True
        ctx.finding(
            "critical",
            "exposure",
            "Role can be assumed by any AWS account",
            "The trust policy allows every principal"
            + (" and the role is an administrator." if admin else "."),
            "Limit the trust policy to the accounts and roles that need it.",
            asset,
        )
    if policy.unscoped_github_trust(trust):
        ctx.finding(
            "high",
            "exposure",
            "Role trusts any GitHub repository",
            "The trust policy does not limit which repositories can assume this role.",
            "Add a condition on token.actions.githubusercontent.com:sub that names your repositories.",
            asset,
        )
    if not _managed_by_aws(role) and _unused(role["CreateDate"], last_used):
        ctx.finding(
            "medium" if admin else "low",
            "identity",
            f"Role has not been used in {UNUSED_DAYS} days",
            f"Role use: {_since(last_used)}." + (" It is an administrator." if admin else ""),
            "Remove the role if nobody needs it. Check first for yearly or emergency use.",
            asset,
        )
    if outside:
        no_id = "" if policy.has_external_id(trust) else " No external ID is required."
        ctx.finding(
            "high" if admin else "medium",
            "identity",
            "Administrator role trusts an outside account" if admin else "Role trusts an outside account",
            f"{', '.join(outside)} can assume this role and is not recognised as yours.{no_id}",
            "Confirm who owns the account, and require an external ID for vendors.",
            asset,
        )


@collector("s3", "S3 buckets")
def buckets(ctx: Context):
    client = ctx.client("s3", ctx.open_region)
    found = list(ctx.pages(client, "list_buckets", "Buckets"))
    ok, block = ctx.attempt(
        "S3 account public access block",
        lambda: ctx.client("s3control", ctx.open_region).get_public_access_block(AccountId=ctx.account),
        absent=("NoSuchPublicAccessBlockConfiguration",),
    )
    account_block = (block or {}).get("PublicAccessBlockConfiguration", {})
    where = ctx.together(lambda b: _bucket_region(ctx, client, b), found)
    located = list(zip(found, where, strict=True))
    clients = {region: ctx.client("s3", region) for region in {r for _, r in located}}
    ctx.together(lambda item: _bucket(ctx, clients[item[1]], *item, account_block, ok), located)


def _bucket_region(ctx: Context, client, bucket: dict) -> str:
    if bucket.get("BucketRegion"):
        return bucket["BucketRegion"]
    _, result = ctx.attempt("S3 bucket location", lambda: client.get_bucket_location(Bucket=bucket["Name"]))
    location = (result or {}).get("LocationConstraint")
    # Buckets in us-east-1 report no location, and very old buckets in Ireland report "EU".
    return {"EU": "eu-west-1", None: "us-east-1" if result else ctx.home_region}.get(location, location)


def _bucket(ctx: Context, s3, bucket: dict, region: str, account_block: dict, account_block_known: bool):
    if ctx.scan.halted:
        return
    name = bucket["Name"]

    def read(what, method, *absent):
        return ctx.attempt(f"S3 {what}", lambda: getattr(s3, method)(Bucket=name), absent)

    status_ok, status = read("policy status", "get_bucket_policy_status", "NoSuchBucketPolicy")
    _, resource_policy = read("bucket policies", "get_bucket_policy", "NoSuchBucketPolicy")
    acl_ok, acl = read("access lists", "get_bucket_acl")
    block_ok, block = read(
        "bucket public access block", "get_public_access_block", "NoSuchPublicAccessBlockConfiguration"
    )
    logging_ok, logging = read("access logging", "get_bucket_logging")
    version_ok, versioning = read("versioning", "get_bucket_versioning")

    bucket_block = (block or {}).get("PublicAccessBlockConfiguration", {})

    def blocked(setting: str) -> bool:
        return bool(bucket_block.get(setting) or account_block.get(setting))

    by_policy = bool(((status or {}).get("PolicyStatus") or {}).get("IsPublic")) and not blocked(
        "RestrictPublicBuckets"
    )
    grants = [
        g["Permission"]
        for g in (acl or {}).get("Grants", [])
        if (g.get("Grantee") or {}).get("URI") in _EVERYONE
    ]
    by_acl = bool(grants) and not blocked("IgnorePublicAcls")
    asset = ctx.asset(
        "s3",
        "bucket",
        name,
        region=region,
        arn=f"arn:{ctx.partition}:s3:::{name}",
        created=bucket.get("CreationDate"),
        public=by_policy or by_acl,
        details={
            "public_access": "yes" if by_policy or by_acl else "no" if status_ok and acl_ok else "unknown",
            "access_logs_to": ((logging or {}).get("LoggingEnabled") or {}).get("TargetBucket")
            or ("off" if logging_ok else "unknown"),
            "versioning": (versioning or {}).get("Status") or ("off" if version_ok else "unknown"),
        },
    )
    if not asset.public and not (status_ok and acl_ok):
        asset.public = None
    if asset.public:
        how = " and ".join(
            filter(
                None,
                [
                    "its bucket policy" if by_policy else "",
                    f"its access list ({', '.join(grants)})" if by_acl else "",
                ],
            )
        )
        caveat = (
            ""
            if block_ok and account_block_known
            else " A public access block may still apply but could not be read."
        )
        ctx.finding(
            "high",
            "exposure",
            "S3 bucket is public",
            f"Opened to everyone by {how}.{caveat}",
            # Two of the four settings only stop new public policies and access lists. Name the two that close
            # what is open now, so that nobody turns on the wrong one and believes that the bucket is closed.
            "Unless the bucket is meant to serve public files, turn on all four Block Public Access settings. "
            "RestrictPublicBuckets closes access through the bucket policy it has now, and IgnorePublicAcls "
            "through its access list. BlockPublicPolicy and BlockPublicAcls only stop new ones.",
            asset,
        )
        if logging_ok and not (logging or {}).get("LoggingEnabled"):
            ctx.finding(
                "medium",
                "visibility",
                "Public bucket has no access logs",
                "You could not tell from S3 access logs who downloaded what.",
                "Turn on server access logging, or CloudTrail data events for this bucket.",
                asset,
            )
    ctx.report_sharing(
        asset, policy.external_accounts((resource_policy or {}).get("Policy"), ctx.known_accounts)
    )


@collector("cloudfront", "CloudFront distributions")
def cloudfront(ctx: Context):
    for page in ctx.client("cloudfront").get_paginator("list_distributions").paginate():
        for d in page["DistributionList"].get("Items", []):
            ctx.asset(
                "cloudfront",
                "distribution",
                d["Id"],
                arn=d["ARN"],
                name=(d.get("Aliases") or {}).get("Items", [d["DomainName"]])[0],
                state=d.get("Status"),
                public=d.get("Enabled"),
                details={
                    "domain": d["DomainName"],
                    "aliases": (d.get("Aliases") or {}).get("Items"),
                    "origins": [o["DomainName"] for o in (d.get("Origins") or {}).get("Items", [])],
                    "web_acl": d.get("WebACLId"),
                },
            )


@collector("route53", "DNS zones and records")
def dns(ctx: Context):
    client = ctx.client("route53")
    for z in ctx.pages(client, "list_hosted_zones", "HostedZones"):
        zone = z["Id"].split("/")[-1]
        private = (z.get("Config") or {}).get("PrivateZone", False)
        ctx.asset(
            "route53",
            "dns zone",
            zone,
            arn=f"arn:{ctx.partition}:route53:::hostedzone/{zone}",
            name=z["Name"].rstrip("."),
            details={"private": private, "records": z.get("ResourceRecordSetCount")},
        )
        for r in ctx.pages(client, "list_resource_record_sets", "ResourceRecordSets", HostedZoneId=z["Id"]):
            if r["Type"] in ("NS", "SOA"):
                continue
            values = [v["Value"] for v in r.get("ResourceRecords", [])]
            if r.get("AliasTarget"):
                values.append(r["AliasTarget"]["DNSName"])
            ctx.asset(
                "route53",
                "dns record",
                "/".join(filter(None, [zone, r["Name"], r["Type"], r.get("SetIdentifier")])),
                name=r["Name"].rstrip(".").replace("\\052", "*"),
                details={"record_type": r["Type"], "points_to": values, "private_zone": private},
            )
