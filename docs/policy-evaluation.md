# Public managed policy evaluation

Fetched the AWS documentation versions of 18 managed policies on December 11,
2026. Each JSON document was extracted from the linked AWS reference and analyzed
locally without an LLM. The review notes compare the observed findings with the
documented policy purpose and the listed permissions. They are qualitative
observations. They do not measure a population-wide false positive or recall rate.
AWS can change the managed policy versions. Scores below were rerun against
the captured documents after the original PL001 metadata adjustment. This table
records the historical additive scores and 64 KiB cap. See [the current benchmark](benchmark-results.md)
for version 2.0 and the larger input limit.

Rerun with `python -m scripts.evaluate_public_policies` from the repository root.

| Public policy | Score | Matches | Matched rules | Review |
| --- | ---: | ---: | --- | --- |
| [AdministratorAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AdministratorAccess.html) | 100 | 11 | PL001, PL002, PL003, PL004, PL005, PL006, PL007, PL008, PL401, PL402, PL403 | Administrator grant. Findings are expected and overlap. |
| [ReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ReadOnlyAccess.html) | — | — | — | Size coverage gap. The compact document is 106,052 bytes and was rejected. |
| [PowerUserAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/PowerUserAccess.html) | 90 | 5 | PL001, PL401, PL402, PL403 | Fixed miss. Named risks omitted by the first pass now surface as PL401–PL403. |
| [AmazonEC2FullAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonEC2FullAccess.html) | 100 | 6 | PL001, PL403 | Expected broad EC2 deletion and termination finding. |
| [AmazonEC2ReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonEC2ReadOnlyAccess.html) | 20 | 4 | PL001 | Fixed PL001 noise. Four metadata grants now score Low each, for 20 instead of 80. |
| [AmazonRDSFullAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonRDSFullAccess.html) | 80 | 5 | PL001, PL403 | Expected broad RDS deletion finding. |
| [AmazonRDSReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonRDSReadOnlyAccess.html) | 25 | 3 | PL001 | Describe and list-only grants score Low. Log and other reads outside the metadata classification retain their previous severity. |
| [AmazonS3FullAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonS3FullAccess.html) | 70 | 4 | PL001, PL004, PL006, PL403 | Expected broad S3 access and bucket deletion findings. |
| [AmazonS3ReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonS3ReadOnlyAccess.html) | 40 | 2 | PL001, PL004 | Broad object reads still trigger High PL004 even when metadata grants score Low. |
| [AWSKeyManagementServicePowerUser](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSKeyManagementServicePowerUser.html) | 20 | 1 | PL001 | No destructive key finding. The policy grants alias deletion, which does not delete keys. |
| [AWSCloudTrail_FullAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSCloudTrail_FullAccess.html) | 100 | 14 | PL001, PL002, PL006, PL401 | Expected CloudTrail shutdown finding. Management actions are intentional for the administrator persona. |
| [AWSCloudTrail_ReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSCloudTrail_ReadOnlyAccess.html) | 20 | 1 | PL001 | Review noise. The broad resource grant gets PL001, with no monitoring shutdown finding. |
| [AmazonGuardDutyFullAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonGuardDutyFullAccess.html) | 90 | 8 | PL001, PL002, PL006, PL401 | Expected GuardDuty shutdown finding. Service-scoped wildcard PassRole now appears at Medium. |
| [AmazonGuardDutyReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonGuardDutyReadOnlyAccess.html) | 25 | 2 | PL001 | Discovery-only grants score Low. The broad GuardDuty Get family retains its prior severity. |
| [AWSConfigUserAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSConfigUserAccess.html) | 20 | 1 | PL001 | Review noise on Config read and discovery patterns, with no recorder shutdown finding. |
| [AmazonBedrockFullAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonBedrockFullAccess.html) | 100 | 22 | PL001, PL006, PL007, PL302, PL304, PL305 | Expected Bedrock administration findings. PL302 may overstate endpoint scope because service and tag conditions restrict it. |
| [AmazonSageMakerFullAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSageMakerFullAccess.html) | 100 | 61 | PL001, PL002, PL004, PL005, PL006, PL008, PL301, PL302, PL303 | Fixed miss. Studio-only exclusions now preserve workload findings for unrelated resource types. Conditional training-plan actions are still outside this resource-type check. |
| [AWSLambda_FullAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AWSLambda_FullAccess.html) | 80 | 7 | PL001, PL002, PL006, PL104 | Potential path, as expected for the Lambda administrator policy. Actual execution requires a compatible invocation or trigger. |

## Comparison with IAM Access Analyzer documentation

PolicyLens ran the cases below locally. The AWS column maps each case to the
published validation check. A live `ValidatePolicy` run requires authenticated
AWS access and is still pending.

| Case | PolicyLens result | Published IAM Access Analyzer check |
| --- | --- | --- |
| AdministratorAccess | PL002 High along with PL001 Critical and other findings | [PASS_ROLE_WITH_STAR_IN_ACTION_AND_RESOURCE](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html#access-analyzer-reference-policy-checks-security-warning-pass-role-with-star-in-action-and-resource). AWS names this managed policy as an example. |
| AmazonGuardDutyFullAccess wildcard role ARN | PL002 Medium because the statement names the destination services | [PASS_ROLE_WITH_STAR_IN_RESOURCE](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html#access-analyzer-reference-policy-checks-security-warning-pass-role-with-star-in-resource) discusses named role ARNs and the destination-service condition. Severity is PolicyLens's own interpretation. |
| Synthetic GitHub trust policy with `repo:org/*` | PL203 High | [SPECIFIC_GITHUB_REPO_AND_BRANCH_RECOMMENDED](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html) recommends repository and branch scoping. A loose existing subject differs from a missing subject. |

## Regression fixes from the review

- PowerUserAccess now reports named monitoring, role-assumption, and destructive
  permissions under `NotAction` when the named action is outside the exclusions.
- AmazonSageMakerFullAccess now reports broad training and other workload rights
  when `NotResource` excludes only other known resource types.
- AmazonGuardDutyFullAccess and AmazonSageMakerFullAccess now get PL002 for
  `role/*`. A fixed destination-service condition keeps the finding at Medium.
- A provable unconditional global Deny suppresses findings for exclusion grants.

The regression suite uses small synthetic policies that isolate these behaviors.
Large documents, custom conditions, and PL001 noise remain covered by the
limitations in the README.
