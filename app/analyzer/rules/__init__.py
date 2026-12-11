"""Statement-level rules for AWS IAM policy review."""

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from ipaddress import ip_network
from typing import Literal

from ..metadata import is_listing, wildcard_required

Severity = Literal["Critical", "High", "Medium", "Low"]


def _arn_parts(resource: str) -> list[str]:
    parts = resource.split(":", 5)
    if 3 <= len(parts) < 6 and parts[0] == "arn" and parts[1] and parts[2]:
        # IAM fills omitted trailing fields in identity-based policy ARNs.
        parts.extend(["*"] * (6 - len(parts)))
    return parts


@dataclass(frozen=True)
class Statement:
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    excludes_actions: bool
    excludes_resources: bool
    conditions: dict[str, object]
    blocked_actions: frozenset[str] = frozenset()

    def allows_action(self, action: str) -> bool:
        """Check whether an explicit Action pattern covers the named action."""
        name = action.lower()
        return (
            not self.excludes_actions
            and any(fnmatchcase(name, pattern) for pattern in self.actions)
            and not any(fnmatchcase(name, pattern) for pattern in self.blocked_actions)
        )

    def includes_named_action(self, action: str) -> bool:
        """Test only the supplied action, without expanding NotAction."""
        if not self.excludes_actions:
            return self.allows_action(action)
        return not any(fnmatchcase(action.lower(), pattern) for pattern in self.actions)

    def leaves_resource_type_open(self, service: str, kind: str) -> bool:
        """Detect NotResource exclusions that name only other types in this service."""
        if not self.excludes_resources:
            return False
        for resource in self.resources:
            arn = _arn_parts(resource)
            if len(arn) != 6 or arn[0] != "arn" or arn[2] != service:
                return False
            excluded_type, separator, _ = arn[5].partition("/")
            if not separator or excluded_type == kind or not re.fullmatch(r"[a-z0-9-]+", excluded_type):
                return False
        return True

    @property
    def all_resources(self) -> bool:
        return not self.excludes_resources and "*" in self.resources

    def resource_ids(self, service: str) -> tuple[str, ...]:
        """Return the resource components of explicit ARNs for a service."""
        if self.excludes_resources:
            return ()
        parts = (_arn_parts(resource) for resource in self.resources)
        return tuple(arn[5] for arn in parts if len(arn) == 6 and arn[0] == "arn" and arn[2] == service)


@dataclass(frozen=True)
class RuleMatch:
    id: str
    title: str
    severity: Severity
    why_it_matters: str
    fix: str
    fix_snippet: str


def _allow(
    action: str | list[str], resource: str, condition: dict[str, dict[str, str]] | None = None,
) -> dict[str, object]:
    statement: dict[str, object] = {"Effect": "Allow", "Action": action, "Resource": resource}
    if condition is not None:
        statement["Condition"] = condition
    return statement


def _policy_example(*statements: dict[str, object]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements}, indent=2)


EXAMPLE_TRAINING_ROLE = "arn:aws:iam::123456789012:role/demo-training"
EXAMPLE_TRAINING_BUCKET = "arn:aws:s3:::policylens-example-data"
EXAMPLE_SECRET = "arn:aws:secretsmanager:us-east-1:123456789012:secret:demo-training-AbCdEf"
EXAMPLE_KMS_KEY = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-4333-8444-555555555555"

# Only recognize Get families whose names identify metadata or monitoring
# reads. A service-wide Get* can also retrieve payloads or credentials.
METADATA_GET_PREFIXES = (
    "cloudwatch:getmetric",
    "elasticloadbalancing:get",
    "s3:getbucket",
)
METADATA_GET_ACTIONS = {
    "ec2:getsecuritygroupsforvpc",
    "secretsmanager:getresourcepolicy",
    "tag:getresources",
    "tag:gettagkeys",
    "tag:gettagvalues",
}


def _metadata_action(action: str) -> bool:
    _, _, operation = action.partition(":")
    return (
        operation.startswith(("describe", "list"))
        or action.startswith(METADATA_GET_PREFIXES)
        or action in METADATA_GET_ACTIONS
    )


def wildcard_permissions(statement: Statement) -> RuleMatch | None:
    """Flag action and resource patterns and complement grants."""
    broad_actions = statement.excludes_actions or any(
        "*" in action or "?" in action for action in statement.actions
    )
    broad_resources = statement.excludes_resources or any(
        any("*" in part or "?" in part for part in _arn_parts(resource))
        for resource in statement.resources
    )
    if not (broad_actions or broad_resources):
        return None
    metadata_only = (
        not statement.excludes_actions and not statement.excludes_resources
        and all(_metadata_action(action) for action in statement.actions)
    )
    if (
        metadata_only and statement.resources == ("*",) and not broad_actions
        and all(is_listing(action) and wildcard_required(action) for action in statement.actions)
    ):
        return None
    severity: Severity = "Low"
    if not metadata_only:
        if "*" in statement.actions and not statement.excludes_actions and statement.all_resources:
            severity = "Critical"
        elif broad_actions or statement.excludes_resources:
            severity = "High"
        elif statement.all_resources:
            severity = "Medium"
    return RuleMatch(
        "PL001", "Wildcard or exclusion-based permissions", severity,
        "Patterns and exclusions can cover actions or resources beyond the workload's needs.",
        "List required actions and resource ARNs. Separate actions that require a wildcard "
        "resource and restrict them with supported conditions where possible.",
        _policy_example(_allow("s3:GetObject", f"{EXAMPLE_TRAINING_BUCKET}/training/sample.csv")),
    )


def unrestricted_pass_role(statement: Statement) -> RuleMatch | None:
    """Flag PassRole grants without a role ARN boundary."""
    all_roles = statement.all_resources or any(
        resource in ("*", "role/*") for resource in statement.resource_ids("iam")
    )
    if all_roles and statement.allows_action("iam:PassRole"):
        return RuleMatch(
            "PL002", "PassRole on all roles", "High",
            "A workload with service configuration permissions may pass a more privileged role.",
            "List the workload's execution role ARNs and restrict iam:PassedToService "
            "to the intended service.",
            _policy_example(_allow("iam:PassRole", EXAMPLE_TRAINING_ROLE, {
                "StringEquals": {"iam:PassedToService": "sagemaker.amazonaws.com"},
            })),
        )
    return None


IAM_PERMISSION_CHANGES = (
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachGroupPolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PutGroupPolicy",
    "iam:AddUserToGroup",
    "iam:UpdateAssumeRolePolicy",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
)


def privilege_escalation_permissions(statement: Statement) -> RuleMatch | None:
    """Flag IAM actions that can change permissions or issue credentials."""
    matched = [action for action in IAM_PERMISSION_CHANGES if statement.allows_action(action)]
    if matched:
        return RuleMatch(
            "PL003", "IAM privilege escalation permissions", "High",
            f"These actions can change access or credentials: {', '.join(matched)}.",
            "Remove these actions from workload roles. Keep the example read-only grant only "
            "if the workload needs to inspect its execution role. Use a separate, scoped "
            "admin role for policy changes.",
            _policy_example(_allow("iam:GetRole", EXAMPLE_TRAINING_ROLE)),
        )
    return None


S3_DATA_ACTIONS = (
    "s3:ListBucket",
    "s3:ListBucketVersions",
    "s3:GetObject",
    "s3:GetObjectVersion",
    "s3:PutObject",
    "s3:DeleteObject",
    "s3:DeleteObjectVersion",
)


def broad_s3_access(statement: Statement) -> RuleMatch | None:
    """Flag service-wide S3 permissions or data access across all buckets."""
    all_buckets = statement.all_resources or any(
        resource_id in ("*", "*/*") for resource_id in statement.resource_ids("s3")
    )
    all_s3_actions = not statement.excludes_actions and (
        "*" in statement.actions or "s3:*" in statement.actions
    ) and not statement.blocked_actions.intersection({"*", "s3:*"})
    if all_s3_actions or (
        all_buckets and any(statement.allows_action(action) for action in S3_DATA_ACTIONS)
    ):
        return RuleMatch(
            "PL004", "Broad S3 access", "High",
            "Broad S3 permissions can expose training data and model artifacts "
            "or allow unwanted changes.",
            "List the required S3 actions and name the training or model bucket ARNs. "
            "Limit object access to the required prefixes and use s3:prefix for listing.",
            _policy_example(
                _allow("s3:ListBucket", EXAMPLE_TRAINING_BUCKET, {
                    "StringLike": {"s3:prefix": "training/*"},
                }),
                _allow("s3:GetObject", f"{EXAMPLE_TRAINING_BUCKET}/training/*"),
            ),
        )
    return None


def unrestricted_secret_or_decrypt(statement: Statement) -> RuleMatch | None:
    """Flag secret reads or decryption without named resources."""
    if statement.excludes_resources:
        return None
    matched = []
    replacements = []
    for action, service, resource_type, example_arn in (
        ("secretsmanager:GetSecretValue", "secretsmanager", "secret:*", EXAMPLE_SECRET),
        ("kms:Decrypt", "kms", "key/*", EXAMPLE_KMS_KEY),
    ):
        if not statement.allows_action(action):
            continue
        if statement.all_resources or any(
            resource_id in ("*", resource_type) for resource_id in statement.resource_ids(service)
        ):
            matched.append(action)
            replacements.append(_allow(action, example_arn))
    batch = statement.allows_action("secretsmanager:BatchGetSecretValue") and statement.all_resources
    if batch and not matched:
        return RuleMatch(
            "PL005", "Batch secret retrieval permission", "Medium",
            "BatchGetSecretValue can read multiple secrets when GetSecretValue is also granted "
            "for those secrets. The supplied statement alone does not establish those grants.",
            "Remove batch retrieval if the workload needs only individual secrets. "
            "Limit GetSecretValue to the approved secret ARNs.",
            _policy_example(_allow("secretsmanager:GetSecretValue", EXAMPLE_SECRET)),
        )
    if matched:
        return RuleMatch(
            "PL005", "Unrestricted secret reads or decryption", "High",
            f"These actions can expose credentials or plaintext: {', '.join(matched)}.",
            "Scope GetSecretValue to required secret ARNs and Decrypt to required KMS key "
            "ARNs. Where supported, restrict KMS use to the expected service or encryption context.",
            _policy_example(*replacements),
        )
    return None


BEDROCK_INFERENCE_ACTIONS = ("bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream")
BEDROCK_TARGET_TYPES = (
    "application-inference-profile",
    "bedrock-marketplace-model-endpoint",
    "custom-model-deployment",
    "default-prompt-router",
    "foundation-model",
    "imported-model",
    "inference-profile",
    "prompt-router",
    "provisioned-model",
    "smart-router",
    "system-tool",
)
ALL_BEDROCK_TARGETS = {"*", *(f"{kind}/*" for kind in BEDROCK_TARGET_TYPES)}
TRAINING_ACTION = "sagemaker:CreateTrainingJob"
SENSITIVE_ACTIONS = (
    *IAM_PERMISSION_CHANGES,
    *BEDROCK_INFERENCE_ACTIONS,
    TRAINING_ACTION,
    "iam:PassRole",
    "secretsmanager:GetSecretValue",
    "secretsmanager:BatchGetSecretValue",
    "kms:Decrypt",
    "s3:PutObject",
    "s3:DeleteObject",
    "s3:DeleteObjectVersion",
)
NETWORK_KEYS = {
    "aws:sourcevpc": re.compile(r"vpc-[0-9a-f]{8}(?:[0-9a-f]{9})?"),
    "aws:sourcevpce": re.compile(r"vpce-[0-9a-f]{8}(?:[0-9a-f]{9})?"),
    "aws:sourcevpcarn": re.compile(
        r"arn:aws[a-z-]*:ec2:[a-z0-9-]+:[0-9]{12}:vpc/vpc-[0-9a-f]{8}(?:[0-9a-f]{9})?"
    ),
}


def _restricted_ip(value: str) -> bool:
    try:
        return ip_network(value, strict=False).prefixlen > 0
    except ValueError:
        return False


def _has_context_guard(conditions: dict[str, object]) -> bool:
    """Recognize positive MFA or network checks on an Allow statement."""
    for operator, checks in conditions.items():
        if not isinstance(checks, dict):
            continue
        for key, raw_value in checks.items():
            key = key.lower()
            values = raw_value if isinstance(raw_value, list) else [raw_value]
            if not values:
                continue
            if operator == "Bool" and key == "aws:multifactorauthpresent":
                if all(value is True or value == "true" for value in values):
                    return True
            if operator == "IpAddress" and key == "aws:sourceip":
                if all(isinstance(value, str) and _restricted_ip(value) for value in values):
                    return True
            network_operator = "ArnEquals" if key == "aws:sourcevpcarn" else "StringEquals"
            if operator == network_operator and key in NETWORK_KEYS:
                if all(isinstance(value, str) and NETWORK_KEYS[key].fullmatch(value) for value in values):
                    return True
    return False


def missing_context_conditions(statement: Statement) -> RuleMatch | None:
    """Flag sensitive grants without a recognized MFA or source network check."""
    if not any(statement.allows_action(action) for action in SENSITIVE_ACTIONS):
        return None
    if _has_context_guard(statement.conditions):
        return None
    return RuleMatch(
        "PL006", "Sensitive access lacks an MFA or network condition", "Medium",
        "This statement has no recognized MFA or source network check for sensitive actions.",
        "For human access, enforce MFA through the identity provider or require "
        "aws:MultiFactorAuthPresent where supported. For workload calls, scope access "
        "to approved source IP ranges, VPCs, or VPC endpoints where supported. "
        "The example restricts a direct KMS call to a VPC endpoint.",
        _policy_example(_allow("kms:Decrypt", EXAMPLE_KMS_KEY, {
            "StringEquals": {"aws:SourceVpce": "vpce-0123456789abcdef0"},
        })),
    )


def unscoped_bedrock_invocation(statement: Statement) -> RuleMatch | None:
    """Flag inference grants covering every resource or an entire Bedrock resource type."""
    all_targets = statement.all_resources or any(
        resource_id in ALL_BEDROCK_TARGETS for resource_id in statement.resource_ids("bedrock")
    )
    matched = [action for action in BEDROCK_INFERENCE_ACTIONS if statement.allows_action(action)]
    if all_targets and matched:
        return RuleMatch(
            "PL007", "Unscoped Bedrock model invocation", "High",
            "Broad invocation rights can permit use of unapproved inference targets "
            "and incur unexpected charges.",
            "List approved model or inference-profile ARNs, plus the project and backing "
            "model ARNs required by the inference path.",
            _policy_example(_allow(
                matched, "arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-lite-v1:0",
            )),
        )
    return None


def unscoped_training_job_creation(statement: Statement) -> RuleMatch | None:
    """Flag SageMaker training job creation without a job name boundary."""
    all_jobs = (
        statement.all_resources
        or statement.leaves_resource_type_open("sagemaker", "training-job")
        or any(resource_id in ("*", "training-job/*") for resource_id in statement.resource_ids("sagemaker"))
    )
    if all_jobs and statement.allows_action(TRAINING_ACTION):
        return RuleMatch(
            "PL008", "Unscoped SageMaker training job creation", "High",
            "Broad create permissions allow jobs outside the intended project or workload.",
            "Scope CreateTrainingJob to approved training-job ARNs or a project-specific "
            "job name prefix. Restrict iam:PassRole separately to the job's execution role.",
            _policy_example(_allow(
                TRAINING_ACTION, "arn:aws:sagemaker:us-east-1:123456789012:training-job/demo-project-*",
            )),
        )
    return None


def ai_workload_permissions(statement: Statement) -> Iterator[RuleMatch]:
    """Flag service-specific grants to control AI workloads or disable logging."""
    if "*" in statement.actions and statement.all_resources:
        return  # PL001 already reports account-wide admin access.
    for rule_id, title, service, kind, actions, reason, example in AI_WORKLOAD_CHECKS:
        matched = [action for action in actions if statement.allows_action(action)]
        if not matched:
            continue
        broad = statement.all_resources or (
            kind is not None and (statement.leaves_resource_type_open(service, kind) or any(
                resource in ("*", f"{kind}/*") for resource in statement.resource_ids(service)
            ))
        )
        if broad:
            yield RuleMatch(
                rule_id, title, "High", reason,
                "Grant this operation only to the intended workload or administration role. "
                "Restrict resource ARNs wherever the operation supports them.",
                _policy_example(_allow(
                    "bedrock:GetModelInvocationLoggingConfiguration" if rule_id == "PL305"
                    else "bedrock:GetAgent" if "bedrock:CreateAgent" in matched else matched,
                    example,
                )),
            )


AI_WORKLOAD_CHECKS = (
    ("PL301", "Broad SageMaker notebook URL access", "sagemaker", "notebook-instance",
     ("sagemaker:CreatePresignedNotebookInstanceUrl",),
     "Presigned notebook access can expose notebook sessions outside the intended project.",
     "arn:aws:sagemaker:us-east-1:123456789012:notebook-instance/approved-notebook"),
    ("PL302", "Broad SageMaker endpoint changes", "sagemaker", "endpoint",
     ("sagemaker:CreateEndpoint", "sagemaker:UpdateEndpoint", "sagemaker:DeleteEndpoint"),
     "Endpoint changes can replace deployed inference workloads or disrupt serving.",
     "arn:aws:sagemaker:us-east-1:123456789012:endpoint/approved-endpoint"),
    ("PL303", "Broad SageMaker processing job creation", "sagemaker", "processing-job",
     ("sagemaker:CreateProcessingJob",),
     "Broad processing permissions allow jobs outside the intended project.",
     "arn:aws:sagemaker:us-east-1:123456789012:processing-job/approved-project-*"),
    ("PL304", "Broad Bedrock agent management", "bedrock", "agent",
     ("bedrock:CreateAgent", "bedrock:UpdateAgent", "bedrock:DeleteAgent", "bedrock:CreateAgentActionGroup",
      "bedrock:UpdateAgentActionGroup", "bedrock:DeleteAgentActionGroup"),
     "Agent management can change how agents invoke tools or make agents unavailable.",
     "arn:aws:bedrock:us-east-1:123456789012:agent/EXAMPLE123"),
    ("PL305", "Bedrock invocation logging can be disabled", "bedrock", None,
     ("bedrock:DeleteModelInvocationLoggingConfiguration",),
     "Deleting the configuration stops delivery of Bedrock model invocation logs.",
     "*"),
)


MONITORING_CHANGES = (
    "cloudtrail:StopLogging",
    "cloudtrail:DeleteTrail",
    "cloudtrail:StopEventDataStoreIngestion",
    "cloudtrail:DeleteEventDataStore",
    "guardduty:DeleteDetector",
    "guardduty:UpdateDetector",
    "config:StopConfigurationRecorder",
    "config:DeleteConfigurationRecorder",
    "config:DeleteDeliveryChannel",
)

DESTRUCTIVE_ACTIONS = (
    "ec2:TerminateInstances",
    "ec2:DeleteVolume",
    "ec2:DeleteSnapshot",
    "rds:DeleteDBInstance",
    "rds:DeleteDBCluster",
    "rds:DeleteDBSnapshot",
    "rds:DeleteDBClusterSnapshot",
    "s3:DeleteBucket",
    "kms:ScheduleKeyDeletion",
    "kms:DisableKey",
)


def monitoring_shutdown(statement: Statement) -> RuleMatch | None:
    matched = [action for action in MONITORING_CHANGES if statement.includes_named_action(action)]
    if not matched:
        return None
    return RuleMatch(
        "PL401", "Security monitoring can be disabled", "High",
        "These permissions can interrupt audit collection or threat detection: " + ", ".join(matched) + ".",
        "Remove monitoring shutdown permissions from workload roles. Keep them in a separately "
        "controlled security administration role.",
        _policy_example(_allow(
            ["cloudtrail:DescribeTrails", "guardduty:ListDetectors", "config:DescribeConfigurationRecorders"],
            "*",
        )),
    )


def unscoped_assume_role(statement: Statement) -> RuleMatch | None:
    broad = statement.all_resources or any(
        resource in ("*", "role/*") for resource in statement.resource_ids("iam")
    )
    if not broad or not statement.includes_named_action("sts:AssumeRole"):
        return None
    return RuleMatch(
        "PL402", "AssumeRole without a role name boundary", "High",
        "The caller can request sessions for any matching role whose trust policy permits assumption.",
        "List the exact roles the caller needs and review those roles' trust policies.",
        _policy_example(_allow("sts:AssumeRole", EXAMPLE_TRAINING_ROLE)),
    )


def unscoped_destructive_actions(statement: Statement) -> RuleMatch | None:
    if not statement.all_resources:
        return None
    matched = [action for action in DESTRUCTIVE_ACTIONS if statement.includes_named_action(action)]
    if not matched:
        return None
    return RuleMatch(
        "PL403", "Destructive operations on all resources", "High",
        "These actions can remove infrastructure, data, or key access: " + ", ".join(matched) + ".",
        "Remove destructive operations from workload roles or grant them separately on named resources "
        "that the operator is responsible for.",
        _policy_example(_allow("s3:DeleteBucket", EXAMPLE_TRAINING_BUCKET)),
    )


RULES = (
    wildcard_permissions,
    unrestricted_pass_role,
    privilege_escalation_permissions,
    broad_s3_access,
    unrestricted_secret_or_decrypt,
    missing_context_conditions,
    unscoped_bedrock_invocation,
    unscoped_training_job_creation,
    monitoring_shutdown,
    unscoped_assume_role,
    unscoped_destructive_actions,
)
