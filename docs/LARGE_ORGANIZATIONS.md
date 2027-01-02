# Large organizations

[Back to the README](../README.md)

AWS Enum scans an organization of any size from one computer. It scans several accounts at the same time, saves each account as it finishes, and can carry on after an interruption. Everything stays local: the results are in one SQLite database on your computer, and there is no server to run.

## 1. Create the read-only role in every account

An organization scan signs in to one account and uses a role with the same name in every other account. [`deploy/aws-enum-readonly-role.yaml`](../deploy/aws-enum-readonly-role.yaml) is a CloudFormation template for that role. It attaches the AWS managed **SecurityAudit** and **AWSResourceExplorerReadOnlyAccess** policies, the same two as the [role for a single account](../README.md#create-a-read-only-role-recommended), and trusts only the account you name. It grants no permission to change anything.

You deploy the template yourself. AWS Enum never creates or changes anything in AWS.

| Parameter | What to enter |
| --- | --- |
| `TrustedAccountId` | The account you sign in to when you run AWS Enum, such as your security account |
| `TrustedPrincipalArn` | Optional. The ARN of the one role that may use it. Leave empty to allow any identity in the trusted account that has `sts:AssumeRole` on the role |
| `ExternalId` | Optional. If you set one, enter it as **External ID** when you start the scan |
| `RoleName` | `AWSEnumReadOnly` unless you need another name |

### Member accounts: a StackSet

A StackSet with service-managed permissions deploys the role to every member account, and to accounts that join later.

1. Sign in to the management account, or to an account that is a delegated administrator for CloudFormation StackSets.
2. Open **CloudFormation**, then **StackSets**. If the page asks you to, choose **Activate trusted access**.
3. Choose **Create StackSet**, keep **Service-managed permissions**, and upload the template.
4. Enter the parameters, and tick the box that says the template creates IAM resources with custom names.
5. Choose **Deploy to organization**, or pick organizational units. Leave automatic deployment on.
6. Choose **one** region, such as `us-east-1`. A role exists once for each account, so a second region would fail.

From the command line, with your own account ID and root or organizational unit ID:

```sh
aws cloudformation create-stack-set --stack-set-name aws-enum-readonly \
  --template-body file://deploy/aws-enum-readonly-role.yaml \
  --permission-model SERVICE_MANAGED --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameters ParameterKey=TrustedAccountId,ParameterValue=111122223333
aws cloudformation create-stack-instances --stack-set-name aws-enum-readonly \
  --deployment-targets OrganizationalUnitIds=r-examplerootid --regions us-east-1
```

From a delegated administrator account, add `--call-as DELEGATED_ADMIN` to both commands.

### The management account: a stack

A service-managed StackSet [does not deploy to the management account](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-associate-stackset-with-org.html). If you want it scanned, create the role there as an ordinary stack from the same template:

```sh
aws cloudformation create-stack --stack-name aws-enum-readonly \
  --template-body file://deploy/aws-enum-readonly-role.yaml --capabilities CAPABILITY_NAMED_IAM \
  --parameters ParameterKey=TrustedAccountId,ParameterValue=111122223333
```

The account you sign in to needs no role of its own. AWS Enum scans it with your sign-in.

## 2. Scan

1. Sign in to the trusted account, which should be a delegated administrator such as your security account. It must be allowed to list the organization's accounts and to use the role (`sts:AssumeRole`).
2. Choose **New scan**, then **Every account in the organization**, and enter the role name.
3. Optionally change **Accounts to scan at the same time**. The default is 5.

From the command line:

```sh
aws-enum scan --profile security --organization --role AWSEnumReadOnly
aws-enum scan --profile security --organization --role AWSEnumReadOnly --accounts-at-once 10 --calls-at-once 96
```

While it runs, the page shows how many accounts are finished, waiting and under way, with a bar for each account under way. Closing the browser does not stop a scan. Stopping `aws-enum` does, and then you can resume it.

[![A scan of 30 accounts under way: 9 accounts finished, 16 waiting, and a progress bar for each of the 5 accounts being scanned](../screenshots/progress.png)](../screenshots/progress.png)

### How many at once

| Setting | Default | What it limits |
| --- | --- | --- |
| Accounts at once (`--accounts-at-once`) | 5 | How many accounts are scanned at the same time, from 1 to 25 |
| Calls at once (`--calls-at-once`) | 64 | How many services are being read at the same time across all of those accounts, from 4 to 512 |

AWS limits requests for each account and region separately, so scanning more accounts at once does not push any one account closer to its limits. The limits protect your computer and its connection. Throttled calls are retried with increasing waits. Start with the defaults, and raise them only if your computer and connection are not busy during a scan.

## 3. If a scan is interrupted

Each account is saved in one step when it finishes. If the computer sleeps, loses power or `aws-enum` is stopped, every finished account is kept and nothing is saved half read.

- **In the page:** open the scan and choose **Resume**. Finished accounts are not scanned again.
- **From the command line:** `aws-enum resume`, or `aws-enum resume SCAN-ID`. `aws-enum list` shows saved scans and which can be resumed.

Resume also scans accounts that were denied or that failed. After you fix a role, open the scan and choose the button that says how many accounts are left, such as **Scan the 2 accounts left**. The rest is kept. You must be signed in to the account the scan started from. An external ID is not saved, so you enter it again.

### Scan some accounts again

A partly scanned account counts as finished, so Resume leaves it alone. To read accounts with one result again and keep everything else:

- **In the page:** open **Gaps**, choose a result such as **Partly scanned** above the list of accounts, then choose **Scan these accounts again**.
- **From the command line:** `aws-enum resume SCAN-ID --again partial`. The results you can name are `partial`, `denied`, `failed`, `stopped` and `waiting`, and you can repeat `--again`.

What the account had before is replaced only when the new scan of it finishes.

## 4. If your sign-in runs out

A session of the role lasts an hour, and never longer when your own sign-in is itself a role. AWS Enum renews each account's session from your sign-in, so that limit does not end a long scan.

Your own sign-in can still run out, for example when a single sign-on session ends or pasted keys expire. Then the scan **pauses**. Accounts that were part way are set aside, not saved, and everything finished is kept. Sign in again under **Credentials**, then choose **Resume**. Credentials are never written to disk, so a paused scan cannot carry on by itself.

## 5. Check how complete the scan is

A scan that missed accounts can look clean. Every scan therefore says how much it covered, above the tabs and under **Gaps**:

| Result | Meaning |
| --- | --- |
| Fully scanned | Every check in the account gave an answer |
| Partly scanned | Some checks gave no answer. **Gaps** lists them |
| Access denied | The role could not be used in the account |
| Failed | The scan of the account ended with an error |
| Stopped part way | The scan was stopped before the account finished |
| Suspended or closed | AWS lets nobody scan the account. It is left out of the percentage |
| Not scanned yet | The scan ended before it reached the account |

[![Gaps tab of a scan that was stopped early: marked Incomplete, 40% of accounts fully scanned, with a count of accounts for each result and a Resume button](../screenshots/completeness.png)](../screenshots/completeness.png)

The scan is **complete** only when every active account is fully scanned. Otherwise it is **incomplete**, and the findings and counts cover only what was read. Regions and services that an organization policy closes to an account are listed under **Gaps** but do not make the account partly scanned, because nobody in the account can use them.

**Gaps** also lists every account with its result and the reason AWS gave. Choose a result to see only those accounts. **Export accounts (CSV)** saves the list, for example to hand the accounts that denied access to the team that owns the role. From the command line, `aws-enum list` shows how many accounts of each saved scan were fully scanned.

## Where results are kept

`~/.aws-enum/scans/aws-enum.db`, readable only by you. Scans that earlier versions saved as JSON files in the same folder still open, and are copied into the database the first time. **Gaps** has **Export the whole scan (JSON)**, and each tab exports to CSV. `aws-enum delete SCAN-ID` removes a scan.

## What has been tested

These runs used a simulated organization in which every account's right findings are known beforehand, so each run can say whether any account got a wrong result.

| Accounts | Fully scanned | Assets | Accounts with wrong findings | Time to scan | Memory at peak | Database |
| --- | --- | --- | --- | --- | --- | --- |
| 26 | 26 | 529 | 0 | 54 s | 0.8 GB | 5 MB |
| 101 | 101 | 2,054 | 0 | 2 min 24 s | 0.9 GB | 8 MB |
| 501 | 501 | 10,185 | 0 | 10 min 22 s | 1.0 GB | 22 MB |
| 1,001 | 1,001 | 20,354 | 0 | 25 min 39 s | 1.1 GB | 39 MB |

Each run scanned five accounts at once on a computer with four processor cores. The time for each account stays about the same as the organization grows. The run of 1,001 accounts shared the computer with another test, so its time is on the high side. The memory includes the simulator, which keeps the whole organization in the same process. AWS Enum itself holds only the accounts it is scanning at that moment.

| Check | Result |
| --- | --- |
| One account at a time, then five at once, with 26 accounts | Identical results |
| One scan of 101 accounts that was killed, then stopped, then killed again | It carried on each time, with 25, 53 and 78 accounts finished. Every finished account was kept and no row was saved twice. The end result was identical to a scan that was never interrupted |
| One scan of 101 accounts whose sign-in ran out twice | It paused each time, with 27 and 53 accounts finished, and kept nothing of the 2 and 3 accounts that were under way. After signing in again, the end result was identical to a scan that never lost its sign-in |
| A saved scan of 1,000 accounts and 500,000 assets, opened in a browser | The first screen appeared in 0.3 seconds, and in 1.3 seconds the first time. Each tab opened in under 0.2 seconds, and a search of every asset took about a second. The database was 350 MB |
| One account with 30,411 assets | Every resource was found, with the 640 exposed hosts it should report. Working out the findings took 0.2 seconds and saving took 0.9 seconds. The whole scan took 5 min 32 s, most of it inside the simulator, whose lists slow down as an account grows |
| Scans that the earlier version saved as JSON files | Three opened with the same assets, findings, log sources and gaps as the files |

The simulator answers from memory, so the times leave out AWS response times and throttling. It cannot hold half a million resources, so that scan was written to the database row by row, through the same step that saves a scanned account, and not collected. AWS Enum has not yet been run on a real organization of this size. Do that in an organization you are authorized to review before you rely on it. To repeat the runs, see [Development](../DEVELOPMENT.md).
