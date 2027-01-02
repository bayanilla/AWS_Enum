# AWS Enum

**See what is in your AWS accounts, what the internet can reach, and which logs you would have in an incident.**

AWS Enum is a local workbench for security analysts and account owners. Point it at one AWS account or a whole organization. It lists the systems and services it finds, shows which of them are exposed, and checks the logs and tools that a responder would need. It only reads from AWS, and the results stay on your computer. Use it on accounts you own or are authorized to review.

**Example:** Two servers have public addresses and allow SSH from anywhere, but only one has a route to the internet. Start with that one, then tighten the security group on the other, because one change could expose it too. AWS Enum works this out from the configuration and does not connect to either server.

## See an example before connecting an account

The screenshots come from the built-in demo, which scans a simulated organization with three accounts. To open the demo yourself, you need Python 3.10 or later, on macOS or Linux:

```sh
git clone https://github.com/bayanilla/AWS_Enum.git
cd AWS_Enum
./start.sh --demo
```

The first run sets everything up in a `.venv` folder, which can take a few minutes. Nothing is sent to AWS. When the page opens, choose **Start a scan**, then **Every account in the organization**, and enter `SecurityAudit` as the role. Press Ctrl+C in the terminal to stop the tool.

[![Overview of the demo organization: counts of accounts, assets, internet-facing assets, findings and gaps, above charts of assets, findings and log coverage](screenshots/overview.png)](screenshots/overview.png)

**Overview:** start here. It sums up the scan and lists what to look at first. The **View** list has four layouts: Balanced (the default), Exposure first, Inventory first and Incident response.

[![Exposure tab with one finding open: two instances that accept connections from anywhere, and what to do about it](screenshots/exposure.png)](screenshots/exposure.png)

**Exposure:** see what the internet or an outside account can reach, and which identities are risky. Select a finding for the affected assets and what to do.

[![Assets tab filtered to internet-facing assets, with the details of one instance open, including its findings and inbound rules](screenshots/assets.png)](screenshots/assets.png)

**Assets:** find out what you have, where it is and who owns it. Search covers every field, so you can paste an IP address, ARN or access key ID from an alert to find what it belongs to. Select an asset for its findings, inbound rules and details.

[![Incident response view of the Overview: a readiness matrix with a row for each account and a column for each log source or tool](screenshots/incident_response.png)](screenshots/incident_response.png)

**Incident response:** check which logs and tools are on before you need them. The readiness matrix has a row for each account, or for each region when you look at a single account. Select a cell to see the evidence and what is affected. The **Visibility** tab has every account and region.

Two more things help with the results. **Gaps** lists everything the scan could not read, so you know what a clean result leaves out. It also says how complete the scan is: a scan that missed accounts is marked **Incomplete** on every tab, with the number of accounts fully scanned. Assets, findings, log sources and gaps all export to CSV.

## Scan a real account

1. Run `./start.sh`. It opens the page, or prints the address to open.
2. Open the gear at the top right and choose **Credentials**.
3. Choose how you sign in to AWS, and follow the steps shown:
   - **Access portal:** paste the keys that the portal gives you. Only temporary keys are accepted. They are kept in memory only, and are gone when `aws-enum` stops.
   - **AWS Console:** run `aws login --profile aws-enum`, which needs the AWS CLI 2.32 or later.
   - **A saved AWS profile:** pick any profile on this computer. If it uses single sign-on, you can sign in from there too.
4. Check that the account shown is the one you mean, and choose **Continue to scan**.

**Help** in the gear menu has a click-by-click guide to connecting, scanning and reading the results.

To scan an organization, to scan from the command line or to install by hand, see [Getting started](docs/GETTING_STARTED.md). For hundreds of accounts, see [Large organizations](docs/LARGE_ORGANIZATIONS.md). Before you act on a finding, or take a clean result as good news, [check what the results mean](docs/READING_RESULTS.md).

> **For your computer only.** The page is served to your computer only, and needs the key in the address that `aws-enum` prints. Scans are saved in `~/.aws-enum/scans`, readable only by you. They describe your accounts in detail, so treat them as sensitive. Credentials are never saved or added to a scan.

## Create a read-only role (recommended)

AWS Enum refuses to send any call that is not on its read-only list. If your sign-in can change things, you can also have AWS refuse them. You create a role that can only read, and AWS Enum uses it through your sign-in. This needs no password and no access key. **Help** in the gear menu has the same steps, with copy buttons.

### Create the role

1. In the AWS Console, search for **IAM** and open it.
2. Click **Roles**, then **Create role**.
3. Choose **AWS account**, leave **This account** selected, and click **Next**.
4. Search for **SecurityAudit** and tick the policy with exactly that name. Then search for **AWSResourceExplorerReadOnlyAccess**, tick it too, and click **Next**.
5. Enter **AWSEnumReadOnly** as the role name and click **Create role**.

If you already made the role with only one of the two policies, open it in IAM, click **Add permissions**, then **Attach policies**, and tick the other one.

### Save it as a profile

Sign in with `aws login --profile aws-enum`, then run these three commands one at a time. They print nothing when they work.

```sh
aws configure set role_arn "arn:aws:iam::$(aws sts get-caller-identity --profile aws-enum --query Account --output text):role/AWSEnumReadOnly" --profile aws-enum-readonly
aws configure set source_profile aws-enum --profile aws-enum-readonly
aws configure set region "$(aws configure get region --profile aws-enum)" --profile aws-enum-readonly
```

### Use it

1. Open the gear and choose **Credentials**. If you are connected, click **Use a different account**.
2. Click **A saved AWS profile**, choose **aws-enum-readonly**, and click **Connect**.
3. Check that **Signed in as** starts with **assumed-role/AWSEnumReadOnly**, then click **Continue to scan**.

When your sign-in expires, run `aws login --profile aws-enum` again. The role keeps working. If AWS refuses to let you use the role, check that you are not signed in as the root user, because root cannot use roles.

An IAM user is not a good substitute. In newer AWS accounts that are organized as projects, IAM users cannot have a password, so they would need a long-lived access key.

## Permissions

`aws-enum policy` prints an IAM policy with exactly the actions the tool uses. To scan an organization, the starting profile also needs `sts:AssumeRole` on the member role, and each member role must trust the account you start from. [`deploy/aws-enum-readonly-role.yaml`](deploy/aws-enum-readonly-role.yaml) creates that role in every account with CloudFormation StackSets.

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

## The assistant (preview)

AWS Enum has an assistant that is off until you turn it on. Nothing above needs it. To turn it on, open the gear menu and tick **Assistant (preview)**. The **Ask** tab and the **Explain** buttons then appear. Clear the box to hide them again.

**Explain with the assistant** on a finding says what it means and why it matters, and the **Ask** tab answers questions about a scan in plain language. Each answer is written from the scan records your question is about and from a copy of AWS documentation that comes with AWS Enum, and it cites both. The assistant does not say how to fix anything, because a model can give a fix that does not work. It links the AWS documentation page on the fix instead.

[![Ask tab with an explanation of a public S3 bucket: what it means, why it matters, the AWS documentation page on the fix, and the sources the answer cites](screenshots/assistant.png)](screenshots/assistant.png)

The model that writes the answers runs on your computer. Start it once, in the AWS Enum folder, with Docker:

```sh
docker compose up -d
```

The first run downloads about 8 GB and keeps about 5 GB of it. After that, neither the model nor the documentation needs the internet, and no question or scan record leaves your computer. On a Mac, [Ollama](https://ollama.com/download) without Docker answers faster. The assistant cannot call AWS or change anything.

If your organization allows it, you can connect Amazon Bedrock in your own account, the Anthropic API or the OpenAI API instead. This is off until you turn it on. Names and IDs are then replaced with placeholders before anything is sent, and `AWS_ENUM_CLOUD_AI=off` removes the choice. [The assistant](docs/ASSISTANT.md) explains every setup, what an answer is based on and what is sent.

## Themes and branding

The gear at the top right has the same seven themes as Cyber Terrain Scout. Graphite is the default, and your browser remembers your choice.

To add your logo and a name before "AWS Enum", such as your company, open the gear and choose **Branding**. Logos can be PNG, JPEG, GIF or WebP, up to 512 KB and 2048 by 2048 pixels. Both are saved in `~/.aws-enum/branding.json` and nothing is uploaded.

## Documentation

| I want to… | Start here |
| --- | --- |
| Install and open the demo | [Getting started](docs/GETTING_STARTED.md) |
| Connect an account, click by click | [Scan a real account](#scan-a-real-account), or **Help** in the gear menu |
| Make sure that AWS refuses any change | [Create a read-only role](#create-a-read-only-role-recommended) |
| Scan an organization | [Scan an organization](docs/GETTING_STARTED.md#scan-an-organization) |
| Scan hundreds of accounts, resume a scan, or deploy the role everywhere | [Large organizations](docs/LARGE_ORGANIZATIONS.md) |
| Scan from the command line | [Scan without the page](docs/GETTING_STARTED.md#scan-without-the-page) |
| Decide what I can conclude from a result | [Reading results](docs/READING_RESULTS.md) |
| Turn on the assistant, and ask questions about a scan offline or with a cloud model | [The assistant](docs/ASSISTANT.md) |
| Contribute or maintain the project | [Development](DEVELOPMENT.md) |

## License

AWS Enum is available under the [PolyForm Noncommercial License 1.0.0](LICENSE), the same license as Cyber Terrain Scout. If you are evaluating it for a business or planning any commercial use, confirm permission with the project owner first. This summary does not change the license.

The file in [docs-index](docs-index/README.md) is not part of that. It holds AWS documentation, © Amazon Web Services, Inc. or its affiliates, and is available under CC BY-SA 4.0. The model in the container, Google's Gemma 4, and Ollama have their own licenses, Apache 2.0 and MIT.
