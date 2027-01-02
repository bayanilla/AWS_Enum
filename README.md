# AWS Enum

AWS Enum shows an analyst what is in an AWS account or a whole organization, in a web page on their own computer. It answers three questions:

- **Assets:** what systems and services do we have, where are they, and who owns them?
- **Exposure:** what can the internet or an outside account reach?
- **Visibility:** if something happened, which logs and tools would a responder have?

It only reads from AWS. Use it on accounts you own or are authorized to review.

## Try it without an AWS account

You need Python 3.10 or later, on macOS or Linux.

```sh
git clone https://github.com/bayanilla/AWS_Enum.git
cd AWS_Enum
./start.sh --demo
```

The first run sets everything up in a `.venv` folder, which can take a few minutes. Later runs open the tool right away. Press Ctrl+C in the terminal to stop it. If port 8750 is taken, the tool uses the next free port and says so in the terminal.

The demo scans a simulated organization with three accounts. Nothing is sent to AWS.

To set it up by hand instead:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[demo]'
aws-enum ui --demo
```

## Scan a real account

1. Run `./start.sh`. It opens the page, or prints the address to open.
2. Open the gear at the top right and choose **Credentials**.
3. Choose how you sign in to AWS, and follow the steps shown:
   - **Access portal:** paste the keys that the portal gives you. Only temporary keys are accepted. They are kept in memory only, and are gone when `aws-enum` stops.
   - **AWS Console:** run `aws login --profile aws-enum`, which needs the AWS CLI 2.32 or later.
   - **A saved AWS profile:** pick any profile on this computer. If it uses single sign-on, you can sign in from there too.
4. Check that the account shown is the one you mean, and choose **Continue to scan**.

**Help** in the gear menu has a click-by-click guide to connecting, scanning and reading the results.

To scan an **organization**, sign in to a delegated administrator account, such as your security account. It needs permission to list the organization's accounts. The management account also works, but AWS [recommends using it only for tasks that need it](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_best-practices_mgmt-acct.html). Enter the name of a role that exists in every member account and that your profile can assume. Accounts where the role is missing are listed under **Gaps**, and the scan carries on.

You can also scan without the page. The result appears in the page the next time you open it. Run `. .venv/bin/activate` first, so that the terminal finds `aws-enum`:

```sh
aws-enum scan --profile my-profile
aws-enum scan --profile my-profile --organization --role SecurityAudit --region us-east-1 --region eu-west-1
```

The Overview has four views in its **View** list: Balanced (the default), Exposure first, Inventory first and Incident response. Your browser remembers your choice. Incident response has a readiness matrix: one row for each account, or for each region when you look at a single account. Select a cell to see the evidence and what is affected.

The gear at the top right has the themes, which are the same seven as in Cyber Terrain Scout. Graphite is the default, with a steel blue accent here, and your browser remembers your choice.

## Create a read-only role (recommended)

AWS Enum refuses to send any call that is not on its read-only list. If your sign-in can change things, you can also have AWS refuse them. You create a role that can only read, and AWS Enum uses it through your sign-in. This needs no password and no access key. **Help** in the gear menu has the same steps, with copy buttons.

**Create the role**

1. In the AWS Console, search for **IAM** and open it.
2. Click **Roles**, then **Create role**.
3. Choose **AWS account**, leave **This account** selected, and click **Next**.
4. Search for **SecurityAudit** and tick the policy with exactly that name. Then search for **AWSResourceExplorerReadOnlyAccess**, tick it too, and click **Next**.
5. Enter **AWSEnumReadOnly** as the role name and click **Create role**.

If you already made the role with only one of the two policies, open it in IAM, click **Add permissions**, then **Attach policies**, and tick the other one.

**Save it as a profile**

Sign in with `aws login --profile aws-enum`, then run these three commands one at a time. They print nothing when they work.

```sh
aws configure set role_arn "arn:aws:iam::$(aws sts get-caller-identity --profile aws-enum --query Account --output text):role/AWSEnumReadOnly" --profile aws-enum-readonly
aws configure set source_profile aws-enum --profile aws-enum-readonly
aws configure set region "$(aws configure get region --profile aws-enum)" --profile aws-enum-readonly
```

**Use it**

1. Open the gear and choose **Credentials**. If you are connected, click **Use a different account**.
2. Click **A saved AWS profile**, choose **aws-enum-readonly**, and click **Connect**.
3. Check that **Signed in as** starts with **assumed-role/AWSEnumReadOnly**, then click **Continue to scan**.

When your sign-in expires, run `aws login --profile aws-enum` again. The role keeps working. If AWS refuses to let you use the role, check that you are not signed in as the root user, because root cannot use roles.

An IAM user is not a good substitute. In newer AWS accounts that are organized as projects, IAM users cannot have a password, so they would need a long-lived access key.

## Permissions

`aws-enum policy` prints an IAM policy with exactly the actions the tool uses. To scan an organization, the starting profile also needs `sts:AssumeRole` on the member role, and each member role must trust the account you start from.

Use temporary credentials, such as single sign-on or a role. The tool works with long-lived access keys and with the root user, but it warns you about both.

Read-only is enforced in the tool as well. `aws_enum/permissions.py` lists every API call it can make, and any other call is refused before it is sent. This holds even if you run it with administrator credentials. The list leaves out calls that return stored data, such as S3 objects, secret values, parameters and log events.

## What it looks at

| Area | Covered |
| --- | --- |
| Compute | EC2, Auto Scaling, Lambda, ECS, EKS, ECR, machine images |
| Network | VPCs, subnets, route tables and network ACLs (used to work out exposure, not listed as assets), security groups, network interfaces, Elastic IPs, load balancers, CloudFront, Route 53, API Gateway |
| Data | S3, EBS volumes and snapshots, RDS and Aurora, Redshift, DynamoDB, ElastiCache, OpenSearch, EFS |
| Identity and keys | IAM users, roles and policies, root user, KMS, Secrets Manager (names only), ACM |
| Messaging and operations | SQS, SNS, CloudFormation, CloudWatch log groups |
| Logs and detection | CloudTrail, GuardDuty, Config, Security Hub, Access Analyzer, VPC flow logs, Systems Manager |
| Everything else | Any resource that has, or once had, a tag, and untagged resources where AWS Resource Explorer is set up |

Search under **Assets** covers every field, so you can paste an IP address, ARN or access key ID from an alert to find what it belongs to.

## Reading the results

- **Check Gaps first.** It lists everything the scan could not read. A check that was refused shows as *Unknown*, never as *Off*. Accounts that could not be opened count as *Unknown* too.
- **Internet-facing has three answers:** yes, no and *Unknown*. *Unknown* means that a security group, listener or policy could not be read, so check those by hand.
- **"Partly on" means that something is missing.** A log source that is on but fails to deliver its logs shows as *Partly on*, with the error from AWS.
- **Inbound rules** are listed on each security group, and on everything that uses it. Select an asset to see them.
- **Network exposure is worked out, not tested.** It compares public addresses with security group rules, network ACLs and routes to an internet gateway. It does not check firewalls on the way or [VPC Block Public Access](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa.html), and it does not connect to anything. If a route table or network ACL could not be read, the finding stays and says so.
- **"Kept off the internet by its network path only"** means that the security group lets everyone in, and only a route or network ACL stops them. It is not exposed now, but one change could expose it.
- **Untagged resources in services not listed above** are found only in regions where AWS Resource Explorer already has an index and a default view. The scan never turns Resource Explorer on, because that would create resources in your account. **Gaps** names the regions where it is missing.
- **"Administrator" means that a policy grants full access.** The scan looks for policies that allow every action on every resource. It does not work out what someone can really do: explicit denies, permissions boundaries and organization policies can take some of that access away, and narrower permissions can sometimes be used to gain full access. Use the [IAM policy simulator](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html) when you need to be sure about one person or role.
- **A "very wide range"** is not the whole internet, but is too large to belong to one office or partner. The largest ones, wider than an IPv4 /8, are rated as high as an open port and count as internet-facing.
- **Deleted instances are not counted as assets.** EC2 and the AWS tagging service can keep listing an instance for a while after it is deleted. Search for its ID, name or tag to find it, or choose **Show** above the asset list.
- **"Not used in 90 days" is a prompt to check,** not proof that something is safe to remove. Some roles exist for yearly or emergency use.
- **"Outside account" means an account that the scan does not know.** If your profile cannot list the organization, your own other accounts can show up this way.

## Where results are kept

Scans are saved in `~/.aws-enum/scans`, readable only by you. They describe your accounts in detail, so treat them as sensitive. Delete the files to remove them.

The page is served to your computer only, and needs the key in the address that `aws-enum` prints. Credentials are never saved or added to a scan.

## Your own name and logo

Open the gear and choose **Branding** to add your logo and a name before "AWS Enum", such as your company. It works like the Branding page of Cyber Terrain Scout. Logos can be PNG, JPEG, GIF or WebP, up to 512 KB and 2048 by 2048 pixels. Both are saved in `~/.aws-enum/branding.json` and nothing is uploaded.

## Development

```sh
pip install -e '.[dev]'
pytest
ruff check . && ruff format --check .
```

To add a service, write a collector in `aws_enum/collect_regional.py` or `collect_global.py`, and add its API calls to `aws_enum/permissions.py`.

## License

AWS Enum is available under the [PolyForm Noncommercial License 1.0.0](LICENSE), the same license as Cyber Terrain Scout. If you are evaluating it for a business or planning any commercial use, confirm permission with the project owner first. This summary does not change the license.
