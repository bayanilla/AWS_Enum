# AWS documentation index for the assistant

`aws-docs-core.sqlite.gz` is what the AWS Enum assistant searches when it answers a question. It comes with AWS Enum so that an analyst downloads nothing. The first start unpacks it to `~/.aws-enum/docs/aws-docs.sqlite`, about 100 MB, and every search runs on that computer.

## What is in it

Built on 2027-01-02 from 7,834 pages of these guides on [docs.aws.amazon.com](https://docs.aws.amazon.com/), split into 70,930 passages of about 1,600 characters:

- IAM User Guide
- Amazon EC2 User Guide
- Amazon VPC User Guide, which covers VPC flow logs
- AWS CloudTrail User Guide
- Amazon CloudWatch User Guide and Amazon CloudWatch Logs User Guide
- AWS Organizations User Guide
- AWS Key Management Service Developer Guide
- Amazon S3 User Guide
- Amazon GuardDuty User Guide
- AWS Security Hub User Guide
- AWS Config Developer Guide
- Elastic Load Balancing User Guide, and the guides for Application and Network Load Balancers
- AWS Systems Manager User Guide
- AWS Security Incident Response Guide
- Service Authorization Reference: every IAM action and condition key of every service, 24,074 actions

Each passage keeps the address of the page it came from, and the assistant shows that address with every answer.

## License

This file is not covered by the license of AWS Enum's code.

It contains AWS documentation, © Amazon Web Services, Inc. or its affiliates. AWS makes its documentation available under the [Creative Commons Attribution-ShareAlike 4.0 International License](https://creativecommons.org/licenses/by-sa/4.0/legalcode) (CC BY-SA 4.0), as the [AWS Site Terms](https://aws.amazon.com/terms/) say.

Changes made: pages were split into passages, page anchors and SDK code samples were left out, repeated paragraphs were kept once, and the Service Authorization Reference was rewritten as one sentence for each action. The text is otherwise AWS's own. AWS does not endorse AWS Enum.

The index file is available under the same license, CC BY-SA 4.0. The documentation comes with no warranty.

## Build it again

AWS changes its documentation often. To make a new index, run this in the AWS Enum folder. It reads about 8,000 pages and takes a few minutes.

```sh
.venv/bin/aws-enum docs build --out docs-index/aws-docs-core.sqlite
gzip -9 -f docs-index/aws-docs-core.sqlite
```

Then update the date and the counts above. `aws-enum docs build --full` adds every other guide AWS publishes. That file is too large for this folder, so use it with `aws-enum docs install FILE`.
