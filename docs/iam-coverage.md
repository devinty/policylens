# IAM coverage

PolicyLens reviews a supplied identity or role trust policy. It accepts action
patterns, incomplete identity-policy ARNs, and common IAM conditions. It can
suppress sufficiently proven Deny coverage and match selected named operations
under `NotAction`. For SageMaker, it recognizes a restricted subset of
`NotResource` patterns that exclude unrelated resource types. It leaves
ambiguous Denies and exclusions visible. [IAM evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html) · [IAM ARN reference](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html)

| Classification | Meaning |
| --- | --- |
| Validation error | Input failed the analyzer's structural, byte, nesting, or statement limits. This is a local error, not an AWS validation result. |
| Grant | A modeled grant meets a rule's scope criteria within the supplied policy. Other AWS policy layers can still change effective permissions. |
| Potential | A wildcard or batch permission merits review, and the engine has limited evidence of its concrete effect. |
| Context-dependent | A trust or delegation finding depends on caller identity, trust, other grants, or runtime context. |
| Coverage note | The snapshot could not verify a pattern or literal ARN pairing, or the policy contains unresolved resource variables. This is advisory and does not affect scoring. |

The bundled AWS snapshot covers IAM, STS, Bedrock, SageMaker, S3, KMS, Secrets
Manager, Lambda, EC2, RDS, CloudTrail, GuardDuty, and AWS Config. It contains
source hashes, AWS schema versions, action properties, action and resource
condition keys, and resource ARN templates. This upstream snapshot has no
required-resource or dependent-action markers for those entries. PolicyLens
does not infer required resource combinations or dependencies from their
absence. It uses the snapshot for known patterns, advisory literal ARN checks,
and a narrow correction for listings that require a wildcard resource.
[AWS Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html)

Run `python -m app.analyzer.metadata.update` to refresh all 13 official service
files and review the resulting snapshot diff before committing. The current
snapshot loads locally. Refreshing it is the only network-dependent operation
in the metadata module.

Conditions outside the recognized checks remain opaque. The engine does not
resolve policy variables or compose SCPs, permission boundaries, resource
policies, session policies, or actual role trust for a delegation finding.
Metadata support in a service does not imply that PolicyLens implements all
security checks for that service. See the [rule guide](rule-guide.md).
