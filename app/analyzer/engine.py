"""Validate policy JSON and generate deterministic findings."""

import json
import re
from dataclasses import dataclass, replace
from functools import cached_property
from itertools import chain, groupby
from os import environ
from typing import Any

from .metadata import action_pattern_known, resource_compatible
from .scoring import risk_score
from .permissions import condition_values, effective_allow, role_paths
from .rules import RULES, RuleMatch, Severity, Statement, ai_workload_permissions

MAX_POLICY_BYTES = 256 * 1024
MAX_JSON_DEPTH = 32
MAX_STATEMENTS = 6000
MAX_FIELD_VALUES = 2048
MAX_ACTION_LENGTH = 256
MAX_RESOURCE_LENGTH = 2048


def configured_policy_limit() -> int:
    kib = int(environ.get("POLICYLENS_MAX_POLICY_KIB", str(MAX_POLICY_BYTES // 1024)))
    if not 1 <= kib <= 448:
        raise ValueError("POLICYLENS_MAX_POLICY_KIB must be between 1 and 448.")
    return kib * 1024
SEVERITIES: tuple[Severity, ...] = ("Critical", "High", "Medium", "Low")
ACTION_PATTERN = re.compile(r"(?:\*|[a-z0-9-]+:[a-z0-9*?]+)", re.ASCII)


class PolicyValidationError(ValueError):
    """The supplied policy cannot be analyzed."""


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: Severity
    statement_index: int
    statement_sid: str | None
    why_it_matters: str
    fix: str
    fix_snippet: str
    related_statement_index: int | None = None
    unrestricted_scope: bool = False

    @property
    def confidence(self) -> str:
        if self.related_statement_index is not None or self.id in {"PL201", "PL202", "PL203"}:
            return "context-dependent"
        if self.id == "PL001" or (self.id == "PL005" and self.severity == "Medium"):
            return "potential"
        return "grant"


@dataclass(frozen=True)
class FindingGroup:
    finding: Finding
    statement_numbers: tuple[int, ...]

    @property
    def statement_label(self) -> str:
        if len(self.statement_numbers) == 1:
            return f"Statement {self.statement_numbers[0]}"

        ranges = []
        for _, consecutive in groupby(
            enumerate(self.statement_numbers), key=lambda item: item[1] - item[0],
        ):
            numbers = [number for _, number in consecutive]
            first, last = numbers[0], numbers[-1]
            ranges.append(str(first) if first == last else f"{first}–{last}")
        return "Statements " + ", ".join(ranges)


@dataclass(frozen=True)
class Report:
    findings: tuple[Finding, ...]
    risk_score: int
    severity_summary: dict[Severity, int]
    coverage_notes: tuple[str, ...] = ()

    @cached_property
    def finding_groups(self) -> tuple[FindingGroup, ...]:
        """Group repeated report content while keeping distinct rule variants."""
        groups: dict[tuple[RuleMatch, int | None], list[Finding]] = {}
        for finding in self.findings:
            key = RuleMatch(
                finding.id, finding.title, finding.severity, finding.why_it_matters,
                finding.fix, finding.fix_snippet,
            )
            groups.setdefault((key, finding.related_statement_index), []).append(finding)
        return tuple(
            FindingGroup(matches[0], tuple(item.statement_index + 1 for item in matches))
            for matches in groups.values()
        )

    @cached_property
    def grouped_statement_sids(self) -> dict[int, str]:
        """List statement IDs once for matches displayed in grouped ranges."""
        grouped_numbers = {
            number
            for group in self.finding_groups if len(group.statement_numbers) > 1
            for number in group.statement_numbers
        }
        return {
            finding.statement_index + 1: finding.statement_sid
            for finding in self.findings
            if finding.statement_sid and finding.statement_index + 1 in grouped_numbers
        }


def _unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    members: dict[str, Any] = {}
    for key, value in pairs:
        if key in members:
            raise PolicyValidationError("Policy JSON contains a duplicate member.")
        members[key] = value
    return members


def _reject_constant(_: str) -> None:
    raise PolicyValidationError("Policy must be valid JSON.")


def _string_list(value: Any, field: str, index: int) -> tuple[str, ...]:
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list) or not values or any(
        not isinstance(item, str) or not item.strip() for item in values
    ):
        raise PolicyValidationError(
            f"Statement {index} {field} must contain one or more non-empty strings."
        )
    if len(values) > MAX_FIELD_VALUES:
        raise PolicyValidationError(f"Statement {index} {field} exceeds {MAX_FIELD_VALUES} values.")
    return tuple(values)


def _validate_statement(raw: Any, index: int) -> tuple[Statement, str | None]:
    if not isinstance(raw, dict) or raw.get("Effect") not in ("Allow", "Deny"):
        raise PolicyValidationError(f"Statement {index} must have Effect Allow or Deny.")
    if ("Action" in raw) == ("NotAction" in raw):
        raise PolicyValidationError(f"Statement {index} must have exactly one action field.")
    if ("Resource" in raw) == ("NotResource" in raw):
        raise PolicyValidationError(f"Statement {index} must have exactly one resource field.")
    action_field = "NotAction" if "NotAction" in raw else "Action"
    resource_field = "NotResource" if "NotResource" in raw else "Resource"
    actions = tuple(action.lower() for action in _string_list(raw[action_field], action_field, index))
    if any(len(action) > MAX_ACTION_LENGTH or not ACTION_PATTERN.fullmatch(action) for action in actions):
        raise PolicyValidationError(f"Statement {index} contains an invalid action pattern.")
    resources = _string_list(raw[resource_field], resource_field, index)
    if any(len(resource) > MAX_RESOURCE_LENGTH for resource in resources):
        raise PolicyValidationError(f"Statement {index} resource pattern exceeds {MAX_RESOURCE_LENGTH} characters.")
    sid = raw.get("Sid")
    if "Sid" in raw and not isinstance(sid, str):
        raise PolicyValidationError(f"Statement {index} Sid must be a string.")
    if "Condition" in raw and not isinstance(raw["Condition"], dict):
        raise PolicyValidationError(f"Statement {index} Condition must be an object.")
    return Statement(
        actions, resources, action_field == "NotAction", resource_field == "NotResource",
        raw.get("Condition", {}),
    ), sid


def policy_statements(policy_json: str | bytes, *, max_bytes: int | None = None) -> list[dict[str, Any]]:
    """Decode a policy and return its statement objects."""
    limit = configured_policy_limit() if max_bytes is None else max_bytes
    try:
        data = policy_json.encode("utf-8") if isinstance(policy_json, str) else policy_json
        if len(data) > limit:
            raise PolicyValidationError(f"Policy exceeds the {limit // 1024} KiB limit.")
        policy = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_members,
                            parse_constant=_reject_constant)
    except PolicyValidationError:
        raise
    except (ValueError, RecursionError):
        raise PolicyValidationError("Policy must be valid UTF-8 JSON.") from None
    pending = [(policy, 1)]
    while pending:
        node, depth = pending.pop()
        if depth > MAX_JSON_DEPTH:
            raise PolicyValidationError(f"Policy JSON exceeds {MAX_JSON_DEPTH} nesting levels.")
        children = node.values() if isinstance(node, dict) else node if isinstance(node, list) else ()
        pending.extend((child, depth + 1) for child in children)
    if not isinstance(policy, dict):
        raise PolicyValidationError("Policy must be a JSON object.")
    raw_statements = policy.get("Statement")
    if isinstance(raw_statements, dict):
        raw_statements = [raw_statements]
    if not isinstance(raw_statements, list) or not raw_statements:
        raise PolicyValidationError("Policy must contain at least one statement.")

    if len(raw_statements) > MAX_STATEMENTS:
        raise PolicyValidationError(f"Policy exceeds {MAX_STATEMENTS} statements.")
    if any(not isinstance(statement, dict) for statement in raw_statements):
        raise PolicyValidationError("Every statement must be an object.")
    return raw_statements


def build_report(findings: list[Finding], coverage_notes: tuple[str, ...] = ()) -> Report:
    summary = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        summary[finding.severity] += 1
    return Report(tuple(findings), risk_score(findings), summary, coverage_notes)


def _statement_matches(statement: Statement) -> tuple[RuleMatch, ...]:
    services = condition_values(statement.conditions, "iam:PassedToService")
    matches = chain(
        filter(None, (rule(statement) for rule in RULES)), ai_workload_permissions(statement),
    )
    return tuple(
        replace(match, severity="Medium") if match.id == "PL002" and services and all(
            re.fullmatch(r"[a-z][a-z0-9.-]*\.amazonaws\.com(?:\.cn)?", item) for item in services
        ) else match
        for match in matches
    )


def analyze_policy(policy_json: str | bytes, *, max_bytes: int | None = None) -> Report:
    """Review grants in a bounded JSON permissions policy."""
    raw_statements = policy_statements(policy_json, max_bytes=max_bytes)
    statements = [_validate_statement(raw, index) for index, raw in enumerate(raw_statements)]
    unsupported = sorted({action for statement, _ in statements for action in statement.actions
                          if action != "*" and not action_pattern_known(action)})
    notes = []
    if unsupported:
        examples = ", ".join(action[:80] for action in unsupported[:10])
        notes.append(f"The offline AWS snapshot could not verify {len(unsupported)} action pattern(s): {examples}. "
                     "Rules can still report broad grants involving these actions.")
    incompatible = [
        str(index)
        for index, (statement, _) in enumerate(statements, start=1)
        if not statement.excludes_actions and not statement.excludes_resources
        and len(statement.actions) * len(statement.resources) <= 128
        and any(
            all(resource_compatible(action, resource) is False for resource in statement.resources)
            for action in statement.actions
        )
    ]
    if incompatible:
        notes.append(f"The AWS snapshot could not match some literal action and ARN pairs in "
                     f"{len(incompatible)} statement(s): {', '.join(incompatible[:10])}. Review their resource types.")
    if any("${" in resource for statement, _ in statements for resource in statement.resources):
        notes.append("Resource policy variables were not resolved because request context is unavailable.")
    # Limit the expensive comparison to a bounded number of Deny statements.
    # Unchecked coverage leaves the original finding in place.
    denies = tuple(
        statement for raw, (statement, _) in zip(raw_statements, statements)
        if raw["Effect"] == "Deny" and "Principal" not in raw and "NotPrincipal" not in raw
    )[:200]
    findings = []
    allows = []
    unconditional_matches = {}
    for index, (raw, (statement, sid)) in enumerate(zip(raw_statements, statements)):
        if raw["Effect"] == "Deny":
            continue
        if "Principal" not in raw and "NotPrincipal" not in raw:
            statement = effective_allow(statement, denies)
        if statement is None:
            continue
        if "Principal" not in raw and "NotPrincipal" not in raw:
            allows.append((index, statement))
        cache_key = (
            statement.actions, statement.resources, statement.excludes_actions,
            statement.excludes_resources, statement.blocked_actions,
        )
        matches = None if statement.conditions else unconditional_matches.get(cache_key)
        if matches is None:
            matches = _statement_matches(statement)
            if not statement.conditions and len(unconditional_matches) < 256:
                unconditional_matches[cache_key] = matches
        for match in matches:
            findings.append(Finding(
                match.id, match.title, match.severity, index, sid,
                match.why_it_matters, match.fix, match.fix_snippet,
                unrestricted_scope=statement.all_resources and not statement.conditions,
            ))
    for index, delegate, match in role_paths(allows):
        findings.append(Finding(
            match.id, match.title, match.severity, index, statements[index][1],
            match.why_it_matters, match.fix, match.fix_snippet, delegate,
        ))
    return build_report(findings, tuple(notes))
