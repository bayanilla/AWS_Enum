# AWS Enum

AWS Enum shows an analyst what is in an AWS account or a whole organization, in a web page on their own computer. It answers three questions:

- **Assets:** what systems and services do we have, where are they, and who owns them?
- **Exposure:** what can the internet or an outside account reach?
- **Visibility:** if something happened, which logs and tools would a responder have?

It only reads from AWS. Use it on accounts you own or are authorized to review.

## Try it without an AWS account

You need Python 3.10 or later.

```sh
git clone https://github.com/bayanilla/AWS_Enum.git
cd AWS_Enum
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[demo]'
aws-enum ui --demo
```

The demo scans a simulated organization with three accounts. Nothing is sent to AWS.

## Scan a real account

1. Sign in the way you already do for the AWS CLI, for example `aws sso login --profile my-profile`.
2. Run `aws-enum`. It opens the page, or prints the address to open.
3. Choose **New scan**, pick the profile, and check that the account shown is the one you mean.

To scan an **organization**, start from the management account or a delegated administrator for AWS Organizations. Enter the name of a role that exists in every member account and that your profile can assume. Accounts where the role is missing are listed under **Gaps**, and the scan carries on.

You can also scan without the page. The result appears in the page the next time you open it:

```sh
aws-enum scan --profile my-profile
aws-enum scan --profile my-profile --organization --role SecurityAudit --region us-east-1 --region eu-west-1
```

The gear at the top right has the themes, which are the same seven as in Cyber Terrain Scout. Graphite is the default, and your browser remembers your choice.

## Permissions

`aws-enum policy` prints an IAM policy with exactly the actions the tool uses. To scan an organization, the starting profile also needs `sts:AssumeRole` on the member role.

Read-only is enforced in the tool as well. `aws_enum/permissions.py` lists every API call it can make, and any other call is refused before it is sent. This holds even if you run it with administrator credentials. The list leaves out calls that return stored data, such as S3 objects, secret values, parameters and log events.

## What it looks at

| Area | Covered |
| --- | --- |
| Compute | EC2, Auto Scaling, Lambda, ECS, EKS, ECR, machine images |
| Network | VPCs, subnets, security groups, network interfaces, Elastic IPs, load balancers, CloudFront, Route 53, API Gateway |
| Data | S3, EBS volumes and snapshots, RDS and Aurora, Redshift, DynamoDB, ElastiCache, OpenSearch, EFS |
| Identity and keys | IAM users, roles and policies, root user, KMS, Secrets Manager (names only), ACM |
| Messaging and operations | SQS, SNS, CloudFormation, CloudWatch log groups |
| Logs and detection | CloudTrail, GuardDuty, Config, Security Hub, Access Analyzer, VPC flow logs, Systems Manager |
| Everything else | Any resource that has, or once had, a tag |

Search under **Assets** covers every field, so you can paste an IP address, ARN or access key ID from an alert to find what it belongs to.

## Reading the results

- **Check Gaps first.** It lists everything the scan could not read. A check that was refused shows as *Unknown*, never as *Off*.
- **Network exposure is worked out, not tested.** It compares public addresses with security group rules. It does not check network ACLs or routes, and it does not connect to anything.
- **Untagged resources in services not listed above are not found.**
- **"Outside account" means an account that the scan does not know.** If your profile cannot list the organization, your own other accounts can show up this way.

## Where results are kept

Scans are saved in `~/.aws-enum/scans`, readable only by you. They describe your accounts in detail, so treat them as sensitive. Delete the files to remove them.

The page is served to your computer only, and needs the key in the address that `aws-enum` prints. AWS keys are never entered in the page or saved.

## Development

```sh
pip install -e '.[dev]'
pytest
ruff check . && ruff format --check .
```

To add a service, write a collector in `aws_enum/collect_regional.py` or `collect_global.py`, and add its API calls to `aws_enum/permissions.py`.

## License

AWS Enum is available under the [PolyForm Noncommercial License 1.0.0](LICENSE), the same license as Cyber Terrain Scout. If you are evaluating it for a business or planning any commercial use, confirm permission with the project owner first. This summary does not change the license.
