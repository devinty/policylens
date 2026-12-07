"""Statement-level rules for AWS IAM policy review."""

from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Literal

Severity = Literal["Critical", "High", "Medium", "Low"]


@dataclass(frozen=True)
class Statement:
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    excludes_actions: bool
    excludes_resources: bool

    def allows_action(self, action: str) -> bool:
        """Check whether an explicit Action pattern covers the named action."""
        return not self.excludes_actions and any(
            fnmatchcase(action.lower(), pattern) for pattern in self.actions
        )

    @property
    def all_resources(self) -> bool:
        return not self.excludes_resources and "*" in self.resources

    def resource_ids(self, service: str) -> tuple[str, ...]:
        """Return the resource components of explicit ARNs for a service."""
        if self.excludes_resources:
            return ()
        parts = (resource.split(":", 5) for resource in self.resources)
        return tuple(arn[5] for arn in parts if len(arn) == 6 and arn[0] == "arn" and arn[2] == service)


@dataclass(frozen=True)
class RuleMatch:
    id: str
    title: str
    severity: Severity
    why_it_matters: str
    fix: str


def wildcard_permissions(statement: Statement) -> RuleMatch | None:
    """Flag action and resource patterns and complement grants."""
    broad_actions = statement.excludes_actions or any(
        "*" in action or "?" in action for action in statement.actions
    )
    broad_resources = statement.excludes_resources or any(
        "*" in resource or "?" in resource for resource in statement.resources
    )
    if not (broad_actions or broad_resources):
        return None
    severity: Severity = "Low"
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
    )


def unrestricted_pass_role(statement: Statement) -> RuleMatch | None:
    """Flag PassRole grants without a role ARN boundary."""
    if statement.all_resources and statement.allows_action("iam:PassRole"):
        return RuleMatch(
            "PL002", "PassRole on all roles", "High",
            "A workload with service configuration permissions may pass a more privileged role.",
            "List the workload's execution role ARNs and restrict iam:PassedToService "
            "to the intended service.",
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
            "Remove these actions from workload roles. If needed for administration, "
            "use a dedicated admin role scoped to approved IAM resources.",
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
    )
    if all_s3_actions or (
        all_buckets and any(statement.allows_action(action) for action in S3_DATA_ACTIONS)
    ):
        return RuleMatch(
            "PL004", "Broad S3 access", "High",
            "Broad S3 permissions can expose training data and model artifacts "
            "or allow unwanted changes.",
            "List the required S3 actions and name the training or model bucket ARNs. "
            "Limit object access to the required prefixes and use s3:prefix for listing.",
        )
    return None


def unrestricted_secret_or_decrypt(statement: Statement) -> RuleMatch | None:
    """Flag secret reads or decryption without named resources."""
    if statement.excludes_resources:
        return None
    matched = []
    for action, service, resource_type in (
        ("secretsmanager:GetSecretValue", "secretsmanager", "secret:*"),
        ("kms:Decrypt", "kms", "key/*"),
    ):
        if not statement.allows_action(action):
            continue
        if statement.all_resources or any(
            resource_id in ("*", resource_type) for resource_id in statement.resource_ids(service)
        ):
            matched.append(action)
    if matched:
        return RuleMatch(
            "PL005", "Unrestricted secret reads or decryption", "High",
            f"These actions can expose credentials or plaintext: {', '.join(matched)}.",
            "Scope GetSecretValue to required secret ARNs and Decrypt to required KMS key "
            "ARNs. Where supported, restrict KMS use to the expected service or encryption context.",
        )
    return None


RULES = (
    wildcard_permissions,
    unrestricted_pass_role,
    privilege_escalation_permissions,
    broad_s3_access,
    unrestricted_secret_or_decrypt,
)
