# Reading results

[Back to the README](../README.md)

- **Check Gaps first.** It lists everything the scan could not read. A check that was refused shows as *Unknown*, never as *Off*. Accounts that could not be opened count as *Unknown* too.
- **Internet-facing has three answers:** yes, no and *Unknown*. *Unknown* means that a security group, listener or policy could not be read, so check those by hand.
- **"Partly on" means that something is missing.** A log source that is on but fails to deliver its logs shows as *Partly on*, with the error from AWS.
- **Inbound rules** are listed on each security group, and on everything that uses it. Select an asset to see them.
- **Network exposure is worked out, not tested.** It compares public addresses with security group rules, network ACLs and routes to an internet gateway. It does not check firewalls on the way or [VPC Block Public Access](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa.html), and it does not connect to anything. If a route table or network ACL could not be read, the finding stays and says so.
- **"Kept off the internet by its network path only"** means that the security group lets everyone in, and only a route or network ACL stops them. It is not exposed now, but one change could expose it.
- **Untagged resources in services not listed under [What it looks at](../README.md#what-it-looks-at)** are found only in regions where AWS Resource Explorer already has an index and a default view. The scan never turns Resource Explorer on, because that would create resources in your account. **Gaps** names the regions where it is missing.
- **"Administrator" means that a policy grants full access.** The scan looks for policies that allow every action on every resource. It does not work out what someone can really do: explicit denies, permissions boundaries and organization policies can take some of that access away, and narrower permissions can sometimes be used to gain full access. Use the [IAM policy simulator](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html) when you need to be sure about one person or role.
- **A "very wide range"** is not the whole internet, but is too large to belong to one office or partner. The largest ones, wider than an IPv4 /8, are rated as high as an open port and count as internet-facing.
- **Deleted instances are not counted as assets.** EC2 and the AWS tagging service can keep listing an instance for a while after it is deleted. Search for its ID, name or tag to find it, or choose **Show** above the asset list.
- **"Not used in 90 days" is a prompt to check,** not proof that something is safe to remove. Some roles exist for yearly or emergency use.
- **"Outside account" means an account that the scan does not know.** If your profile cannot list the organization, your own other accounts can show up this way.
