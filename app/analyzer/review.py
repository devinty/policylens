"""Trust relationship checks and comparison of identity-policy findings."""

import json
import re
from fnmatch import fnmatchcase

from .engine import (
    ACTION_PATTERN, MAX_ACTION_LENGTH, Finding, PolicyValidationError, Report, _string_list, build_report,
    analyze_policy, policy_statements,
)
from .permissions import condition_values
from .rules import Severity

ACCOUNT = re.compile(r"[0-9]{12}")
AWS_PRINCIPAL = re.compile(r"(?:arn:[^:]+:iam::)?([0-9]{12})(?::(?:root|(?:role|user)/[^*?]+))?")
GITHUB_SUB = re.compile(r"repo:[\w.-]+/[\w.-]+:(?:ref:refs/(?:heads|tags)/[^*?]+|environment:[^*?]+)")


def _trust_finding(index: int, sid: str | None, rule_id: str, title: str, severity: Severity,
                   reason: str, fix: str, principal: dict, action: str, conditions: dict) -> Finding:
    example = {"Effect": "Allow", "Principal": principal, "Action": action}
    if conditions:
        example["Condition"] = conditions
    return Finding(rule_id, title, severity, index, sid, reason, fix,
                   json.dumps({"Version": "2012-10-17", "Statement": [example]}, indent=2))


def analyze_trust(policy_json: str | bytes, account: str | None = None, *, max_bytes: int | None = None) -> Report:
    """Check role trust statements independently of identity-policy validation."""
    if account is not None and not ACCOUNT.fullmatch(account):
        raise PolicyValidationError("The role account ID must contain 12 digits.")
    findings = []
    for index, raw in enumerate(policy_statements(policy_json, max_bytes=max_bytes)):
        sid = raw.get("Sid")
        conditions = raw.get("Condition", {})
        if raw.get("Effect") not in ("Allow", "Deny") or (
            "Sid" in raw and not isinstance(sid, str)
        ) or not isinstance(conditions, dict) or any(
            field in raw for field in ("Resource", "NotResource", "NotAction", "NotPrincipal")
        ):
            raise PolicyValidationError(f"Statement {index + 1} is not a valid trust statement.")
        actions = tuple(value.lower() for value in _string_list(raw.get("Action"), "Action", index + 1))
        if not all(len(action) <= MAX_ACTION_LENGTH and ACTION_PATTERN.fullmatch(action) for action in actions):
            raise PolicyValidationError(f"Statement {index + 1} contains an invalid action pattern.")
        principal = raw.get("Principal")
        if principal == "*":
            principals = {"AWS": ("*",)}
        elif isinstance(principal, dict) and principal and set(principal) <= {"AWS", "Service", "Federated", "CanonicalUser"}:
            principals = {kind: _string_list(values, "Principal", index + 1)
                          for kind, values in principal.items()}
        else:
            raise PolicyValidationError(f"Statement {index + 1} requires a valid Principal.")
        if raw["Effect"] == "Deny":
            continue
        assume = any(fnmatchcase("sts:assumerole", action) for action in actions)
        oidc = any(fnmatchcase("sts:assumerolewithwebidentity", action) for action in actions)
        saml = any(fnmatchcase("sts:assumerolewithsaml", action) for action in actions)
        aws = {"AWS": "arn:aws:iam::123456789012:role/approved-caller"}
        if (assume or oidc or saml) and any(
            value == "*" for values in principals.values() for value in values
        ):
            findings.append(_trust_finding(
                index, sid, "PL201", "Wildcard trust principal", "High",
                "This statement trusts a wildcard principal, subject to any applicable conditions.",
                "Name approved principals and limit assumption to the intended identity provider or caller.",
                aws, "sts:AssumeRole", {},
            ))
        external = condition_values(conditions, "sts:ExternalId")
        if assume and account and any(
            match and match[1] != account
            for value in principals.get("AWS", ()) if (match := AWS_PRINCIPAL.fullmatch(value))
        ) and not (external and all("${" not in value for value in external)):
            findings.append(_trust_finding(
                index, sid, "PL202", "Cross-account trust without a fixed external ID", "Medium",
                "Third-party callers that share a role across customers may need an external ID "
                "to protect against confused-deputy access.",
                "For third-party integrations, require a unique external ID and name the approved caller.",
                aws, "sts:AssumeRole", {"StringEquals": {"sts:ExternalId": "partner-assigned-id"}},
            ))
        if oidc and any(
            value.endswith(":oidc-provider/token.actions.githubusercontent.com")
            for value in principals.get("Federated", ())
        ):
            subjects = condition_values(conditions, "token.actions.githubusercontent.com:sub")
            subjects = subjects or condition_values(conditions, "token.actions.githubusercontent.com:sub", "StringLike")
            if not subjects or not all(GITHUB_SUB.fullmatch(subject) and "${" not in subject for subject in subjects):
                findings.append(_trust_finding(
                    index, sid, "PL203", "Broad GitHub Actions OIDC subject", "High",
                    "The trust statement lacks a recognized subject pinned to a repository and branch, tag, or environment.",
                    "Pin the subject to approved GitHub repositories and deployment contexts, and require the expected audience.",
                    {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},
                    "sts:AssumeRoleWithWebIdentity", {"StringEquals": {
                        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                        "token.actions.githubusercontent.com:sub": "repo:example-org/example-repo:ref:refs/heads/main",
                    }},
                ))
    return build_report(findings)


def _grant_key(statement: dict) -> str:
    fields = {key: value for key, value in statement.items() if key != "Sid"}
    for key in ("Action", "NotAction", "Resource", "NotResource"):
        if key in fields:
            value = fields[key]
            values = value if isinstance(value, list) else [value]
            fields[key] = sorted({item.lower() if key.endswith("Action") else item for item in values})
    return json.dumps(fields, sort_keys=True, separators=(",", ":"))


def compare_policies(old: bytes, new: bytes, *, max_bytes: int | None = None) -> Report:
    """Return new or changed risky grants, independent of statement order and Sids."""
    def indexed(policy: bytes) -> tuple[Report, list[str]]:
        report = analyze_policy(policy, max_bytes=max_bytes)
        return report, [_grant_key(statement) for statement in policy_statements(policy, max_bytes=max_bytes)]

    def key(finding: Finding, grants: list[str]) -> tuple:
        related = finding.related_statement_index
        return (finding.id, finding.severity, grants[finding.statement_index],
                grants[related] if related is not None else None)

    before, before_grants = indexed(old)
    after, after_grants = indexed(new)
    previous = {key(finding, before_grants) for finding in before.findings}
    return build_report(
        [finding for finding in after.findings if key(finding, after_grants) not in previous],
        after.coverage_notes,
    )
