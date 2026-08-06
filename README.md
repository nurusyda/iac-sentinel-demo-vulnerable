# IaC-Sentinel demo target — deliberately vulnerable

Test fixture for [IaC-Sentinel](https://github.com/nurusyda/IaC-Sentinel).
Every misconfiguration is present on purpose.

| # | Severity | Flaw |
|---|---|---|
| 1 | CRITICAL | Wildcard IAM policy — `*` on `*`, attached to an EC2 role |
| 2 | HIGH | Public S3 bucket — `public-read` ACL, public-access-block disabled |
| 3 | HIGH | Security group opening SSH (22) and MySQL (3306) to `0.0.0.0/0` |
| 4 | HIGH | RDS instance — unencrypted storage, hardcoded credentials, publicly accessible |
| 5 | MEDIUM | No CloudTrail resource (audit gap) |

Also includes one correctly configured private S3 bucket as a negative
control: a scanner that flags it is producing a false positive.

**Do not deploy. Do not copy into real infrastructure.**
