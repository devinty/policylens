"""Offline AWS authorization metadata."""

import gzip
import json
import re
from fnmatch import fnmatchcase
from functools import cache, lru_cache
from pathlib import Path


@cache
def services() -> dict:
    with gzip.open(Path(__file__).with_name("snapshot.json.gz"), "rt", encoding="utf-8") as source:
        snapshot = json.load(source)
    if snapshot["schema"] != 1:
        raise ValueError("Unsupported AWS metadata snapshot schema.")
    return snapshot["services"]


def action_details(action: str) -> dict | None:
    service, _, name = action.lower().partition(":")
    return services().get(service, {}).get("actions", {}).get(name)


@lru_cache(maxsize=512)
def action_pattern_known(pattern: str) -> bool:
    service, _, pattern = pattern.lower().partition(":")
    actions = services().get(service, {}).get("actions", {})
    if "*" not in pattern and "?" not in pattern:
        return pattern in actions
    return any(fnmatchcase(action, pattern) for action in actions)


def wildcard_required(action: str) -> bool:
    details = action_details(action)
    return details is not None and details["resources"] == []


def is_listing(action: str) -> bool:
    details = action_details(action)
    return details is not None and details["properties"].get("IsList") is True


@lru_cache(maxsize=512)
def _arn_pattern(template: str) -> tuple[str, ...]:
    return tuple(re.sub(r"\$\{[^}]+\}", "*", template).split(":", 5))


def resource_compatible(action: str, resource: str) -> bool | None:
    """Check known literal ARN shapes. Return None when coverage is uncertain."""
    if len(resource) > 1024 or not resource.startswith("arn:") or resource.count(":") < 5 or any(
        token in resource for token in ("*", "?", "${")
    ):
        return None
    details = action_details(action)
    if not details or not details["resources"]:
        return None
    templates = services()[action.lower().partition(":")[0]]["resources"]
    options = [templates.get(item["Name"]) for item in details["resources"]]
    if not all(options):
        return None
    parts = resource.split(":", 5)
    return any(
        all(fnmatchcase(value, pattern) for value, pattern in zip(parts, _arn_pattern(template), strict=True))
        for group in options for template in group if len(_arn_pattern(template)) == 6
    )
