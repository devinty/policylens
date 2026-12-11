# Explaining the rules

| Rule | Two-sentence explanation |
| --- | --- |
| PL001 | Wildcards and exclusions can grant access beyond the resources or actions someone intended. Grants limited to recognized description, listing, and metadata reads score Low. |
| PL002 | A caller with broad PassRole can send many roles to a service. Restrict the role ARNs and the destination service. |
| PL003 | Policy attachment and credential creation can change who has access. Limit these actions to controlled administrative identities. |
| PL004 | Broad S3 access can expose or modify training data and model artifacts. Scope grants to the required buckets and object prefixes. |
| PL005 | Broad secret retrieval or key decryption can expose credentials or plaintext. Name the approved secrets and keys and use supported service or encryption-context restrictions. |
| PL006 | A statement grants a sensitive action without a recognized source-network or MFA condition. Review context checks that fit the workload and controls enforced elsewhere. |
| PL007 | A policy lets a caller invoke models across an entire Bedrock resource type or wider scope. Restrict invocation to the models or profiles the workload needs. |
| PL008 | A caller can create SageMaker training jobs outside a project-specific name boundary. Scope training-job ARNs and review the execution role separately. |
| PL101 | Broad PassRole and training job creation appear in different statements. Review the available execution roles and which jobs the caller may start. |
| PL102 | Broad PassRole and processing job creation can delegate work to a more privileged role. Restrict the job scope and allowed execution role together. |
| PL103 | Broad PassRole and notebook creation can attach a more privileged role to a notebook. Review the trusted service and which notebooks the caller can create. |
| PL104 | Broad PassRole and Lambda creation can let a caller attach a more privileged execution role. Running the function still requires an invocation permission or suitable trigger. |
| PL105 | Broad PassRole and Bedrock agent creation can let a caller attach a more privileged agent service role. Review invocation and other prerequisites before treating the path as reachable. |
| PL201 | A wildcard principal can trust more identities than intended. Name the approved principals and scope relevant conditions. |
| PL202 | An external AWS account is trusted without a fixed external ID. For third-party integrations, use a unique identifier to reduce confused-deputy risk. |
| PL203 | A GitHub OIDC subject grants trust beyond a pinned repository and branch, tag, or environment. Require exact deployment contexts and the expected audience. |
| PL301 | Broad presigned notebook URL permissions can open notebook sessions beyond the intended project. Name the approved notebook instances. |
| PL302 | Broad endpoint changes can replace or disrupt deployed inference workloads. Limit these operations to managed endpoints and deployment roles. |
| PL303 | Broad processing-job creation permits jobs outside the intended project. Scope processing-job ARNs to the workload's names. |
| PL304 | Broad Bedrock agent changes can affect tool use or availability. Separate agent administration from ordinary workload permissions. |
| PL305 | Deleting Bedrock model invocation logging configuration can stop delivery of invocation logs. Reserve logging administration for an appropriate role. |
| PL401 | The policy grants an operation that can interrupt CloudTrail, GuardDuty, or AWS Config. Keep monitoring shutdown permissions out of ordinary workload roles. |
| PL402 | A caller may request sessions for any matching role whose trust policy admits it. Name the roles the caller actually needs. |
| PL403 | Selected destructive operations apply to all resources, including instance termination, database or bucket deletion, and key disabling or scheduled deletion. Remove the grant or restrict it to named resources under a controlled role. |
