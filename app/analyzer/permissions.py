"""Conservative permission coverage and cross-statement review."""

import json
from dataclasses import replace
from fnmatch import fnmatchcase

from .rules import EXAMPLE_TRAINING_ROLE, RuleMatch, Statement, _allow, _arn_parts, _policy_example


def condition_values(conditions: dict[str, object], key: str, operator: str = "StringEquals") -> tuple[str, ...]:
    checks = conditions.get(operator)
    if not isinstance(checks, dict):
        return ()
    for name, value in checks.items():
        if name.lower() == key.lower():
            values = value if isinstance(value, list) else [value]
            if values and all(isinstance(item, str) and item for item in values):
                return tuple(values)
    return ()


def _covers(denied: str, allowed: str) -> bool:
    return denied in ("*", allowed) or (
        not any(mark in allowed for mark in ("*", "?", "${"))
        and "[" not in denied and "]" not in denied and "${" not in denied
        and fnmatchcase(allowed, denied)
    )


def _covers_resource(denied: str, allowed: str) -> bool:
    if denied in ("*", allowed):
        return True
    deny_arn, allow_arn = _arn_parts(denied), _arn_parts(allowed)
    return (
        len(deny_arn) == len(allow_arn) == 6
        and deny_arn[0] == "arn"
        and deny_arn[:5] == allow_arn[:5]
        and _covers(deny_arn[5], allow_arn[5])
    )


def _covers_action(denied: str, allowed: str) -> bool:
    service = allowed.partition(":")[0]
    return _covers(denied, allowed) or denied == f"{service}:*"


def effective_allow(allow: Statement, denies: tuple[Statement, ...]) -> Statement | None:
    """Remove grants only when one explicit Deny covers every allowed resource."""
    if any(
        not deny.conditions and not deny.excludes_actions and "*" in deny.actions and deny.all_resources
        for deny in denies
    ):
        return None
    if not denies or allow.excludes_actions or allow.excludes_resources:
        return allow
    resources = tuple(":".join(_arn_parts(resource)) for resource in allow.resources)
    blocked = set()
    remaining = allow.actions
    remaining_checks = 8192
    for deny in denies:
        if deny.excludes_actions or deny.excludes_resources:
            continue
        if deny.conditions and deny.conditions != allow.conditions:
            continue
        patterns = tuple(":".join(_arn_parts(resource)) for resource in deny.resources)
        remaining_checks -= len(patterns) * len(resources) + len(remaining) * len(deny.actions)
        if remaining_checks < 0:
            break
        if not all(
            any(_covers_resource(pattern, resource) for pattern in patterns) for resource in resources
        ):
            continue
        remaining = tuple(
            action for action in remaining if not any(_covers_action(pattern, action) for pattern in deny.actions)
        )
        if not remaining:
            return None
        blocked.update(deny.actions)
    return replace(allow, actions=remaining, blocked_actions=frozenset(blocked))


ROLE_PATHS = (
    ("PL101", "SageMaker training", "sagemaker:CreateTrainingJob", "training-job/"),
    ("PL102", "SageMaker processing", "sagemaker:CreateProcessingJob", "processing-job/"),
    ("PL103", "SageMaker notebooks", "sagemaker:CreateNotebookInstance", "notebook-instance/"),
    ("PL104", "Lambda functions", "lambda:CreateFunction", "function:"),
    ("PL105", "Bedrock agents", "bedrock:CreateAgent", None),
)


def role_paths(allows: list[tuple[int, Statement]]) -> list[tuple[int, int, RuleMatch]]:
    """Correlate broad role delegation and workload creation in separate grants."""
    role_grants = sorted([
        (index, statement) for index, statement in allows
        if statement.allows_action("iam:PassRole")
        and (statement.all_resources or any(
            resource in ("*", "role/*") for resource in statement.resource_ids("iam")
        ))
    ], key=lambda item: (sorted(item[1].actions), sorted(item[1].resources),
                         json.dumps(item[1].conditions, sort_keys=True)))
    matches = []
    for rule_id, workload, action, resource_prefix in ROLE_PATHS:
        service = action.split(":")[0]
        principal = f"{service}.amazonaws.com"
        delegates = [
            index for index, statement in role_grants
            if not (targets := condition_values(statement.conditions, "iam:PassedToService"))
            or any("*" in target or "?" in target or "${" in target for target in targets)
            or principal in targets or f"{principal}.cn" in targets
        ][:2]
        if not delegates:
            continue
        for index, statement in allows:
            if "*" in statement.actions and statement.all_resources:
                continue
            if not statement.allows_action(action) or not (
                statement.all_resources or (resource_prefix is not None and any(
                    resource == "*" or resource.startswith(resource_prefix)
                    for resource in statement.resource_ids(service)
                ))
            ):
                continue
            delegate = next((candidate for candidate in delegates if candidate != index), None)
            if delegate is None:
                continue
            reason = (
                f"iam:PassRole and {action} together may let a workload use a more privileged "
                "execution role if that role trusts the service."
            )
            if service in ("lambda", "bedrock"):
                reason += " The caller would still need a way to invoke the workload."
            matches.append((index, delegate, RuleMatch(
                rule_id, f"Broad role delegation to {workload}", "High",
                reason,
                "Limit PassRole to approved execution roles and restrict workload creation "
                "to the intended resources. Review each execution role's permissions and trust policy.",
                _policy_example(_allow("iam:PassRole", EXAMPLE_TRAINING_ROLE, {
                    "StringEquals": {"iam:PassedToService": principal},
                })),
            )))
    return matches
