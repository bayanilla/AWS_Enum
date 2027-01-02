# Getting started

[Back to the README](../README.md)

## Install and open the demo

You need Python 3.10 or later, on macOS or Linux.

```sh
git clone https://github.com/bayanilla/AWS_Enum.git
cd AWS_Enum
./start.sh --demo
```

The first run sets everything up in a `.venv` folder, which can take a few minutes. Later runs open the tool right away. Press Ctrl+C in the terminal to stop it. If port 8750 is taken, the tool uses the next free port and says so in the terminal.

The demo scans a simulated organization with three accounts. Nothing is sent to AWS.

## Install by hand

`start.sh` does this for you. To do it yourself instead:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[demo]'
aws-enum ui --demo
```

## Scan an account

Follow [Scan a real account](../README.md#scan-a-real-account) in the README. It is best to [create a read-only role](../README.md#create-a-read-only-role-recommended) first.

## Scan an organization

To scan an **organization**, sign in to a delegated administrator account, such as your security account. It needs permission to list the organization's accounts. The management account also works, but AWS [recommends using it only for tasks that need it](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_best-practices_mgmt-acct.html). Enter the name of a role that exists in every member account and that your profile can assume. Accounts where the role is missing are listed under **Gaps**, and the scan carries on.

The starting profile also needs `sts:AssumeRole` on the member role, and each member role must trust the account you start from.

Accounts are scanned several at a time and saved as they finish, so a scan that is interrupted can be resumed. [Large organizations](LARGE_ORGANIZATIONS.md) covers that, and has a CloudFormation template that creates the role in every account.

## Scan without the page

You can also scan without the page. The result is saved, and appears in the page the next time you open it. Add `--out my.scan.json` for a JSON file as well. Run `. .venv/bin/activate` first, so that the terminal finds `aws-enum`:

```sh
aws-enum scan --profile my-profile
aws-enum scan --profile my-profile --organization --role SecurityAudit --region us-east-1 --region eu-west-1
aws-enum list
aws-enum resume
```

`aws-enum list` shows saved scans, and `aws-enum resume` carries on the latest one that did not finish.

## Where results are kept

Scans are saved in `~/.aws-enum/scans`, in one database file that only you can read. They describe your accounts in detail, so treat them as sensitive. `aws-enum delete SCAN-ID` removes one scan, and deleting the folder removes them all.

The page is served to your computer only, and needs the key in the address that `aws-enum` prints. Credentials are never saved or added to a scan.

The assistant's settings are in `~/.aws-enum/assistant.json`, without any API key, and its copy of AWS documentation is in `~/.aws-enum/docs`. With the local model, questions and answers stay on your computer and are not saved. [The assistant](ASSISTANT.md) says what a cloud model is sent, if you choose to connect one.
