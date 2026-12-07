"""Optional explanations based on aggregate analyzer findings."""

import json
import os
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from http.client import HTTPException
from typing import Any
from urllib.request import Request, urlopen

from ..analyzer.engine import Finding

REQUEST_TIMEOUT = 8
MAX_RESPONSE_BYTES = 64 * 1024
MAX_OUTPUT_TOKENS = 512
INSTRUCTIONS = (
    "Explain these AWS IAM risk findings to a small team in plain English. "
    "Use only the supplied findings. Do not speculate about the policy or add findings. "
    "Return a JSON object with a short string 'summary' and a list 'remediation_order'. "
    "List each supplied rule ID exactly once, most urgent first. Return only JSON."
)


@dataclass(frozen=True)
class Explanation:
    summary: str
    remediation_order: tuple[str, ...]


def _post_json(url: str, headers: dict[str, str], body: dict[str, Any]) -> Any:
    request = Request(
        url, data=json.dumps(body).encode("utf-8"), headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urlopen(request, timeout=REQUEST_TIMEOUT) as response:
        data = response.read(MAX_RESPONSE_BYTES + 1)
    if len(data) > MAX_RESPONSE_BYTES:
        raise ValueError("Provider response is too large.")
    return json.loads(data)


def _openai(key: str, model: str, findings_json: str) -> str:
    response = _post_json(
        "https://api.openai.com/v1/responses",
        {"Authorization": f"Bearer {key}"},
        {
            "model": model,
            "instructions": INSTRUCTIONS,
            "input": findings_json,
            "max_output_tokens": MAX_OUTPUT_TOKENS,
            "store": False,
        },
    )
    return "".join(
        block["text"]
        for item in response["output"] if item["type"] == "message"
        for block in item["content"] if block["type"] == "output_text"
    )


def _anthropic(key: str, model: str, findings_json: str) -> str:
    response = _post_json(
        "https://api.anthropic.com/v1/messages",
        {"X-Api-Key": key, "Anthropic-Version": "2023-06-01"},
        {
            "model": model,
            "system": INSTRUCTIONS,
            "messages": [{"role": "user", "content": findings_json}],
            "max_tokens": MAX_OUTPUT_TOKENS,
        },
    )
    return "".join(block["text"] for block in response["content"] if block["type"] == "text")


PROVIDERS = {
    "openai": ("OPENAI_API_KEY", "gpt-4.1-mini", _openai),
    "anthropic": ("ANTHROPIC_API_KEY", "claude-haiku-4-5", _anthropic),
}


@dataclass(frozen=True)
class Explainer:
    model: str
    _key: str = field(repr=False)
    _generate: Callable[[str, str, str], str]

    @classmethod
    def from_env(cls) -> "Explainer | None":
        """Enable only the selected provider when its key is present."""
        provider = PROVIDERS.get(os.getenv("LLM_PROVIDER", "").strip().lower())
        if provider is None:
            return None
        key_name, default_model, generate = provider
        key = os.getenv(key_name, "").strip()
        if not key:
            return None
        model = os.getenv("LLM_MODEL", "").strip() or default_model
        return cls(model, key, generate)

    def explain(self, findings: Sequence[Finding]) -> Explanation | None:
        """Summarize findings without sending statement data or remediation text."""
        if not findings:
            return None
        counts = Counter((item.id, item.title, item.severity) for item in findings)
        metadata = [
            {"id": rule_id, "title": title, "severity": severity, "count": count}
            for (rule_id, title, severity), count in sorted(counts.items())
        ]
        expected_ids = {item.id for item in findings}
        try:
            output = json.loads(self._generate(self._key, self.model, json.dumps(metadata)))
            summary, order = output["summary"], output["remediation_order"]
            if (
                not isinstance(summary, str) or not summary.strip() or len(summary) > 2000
                or not isinstance(order, list) or len(order) != len(expected_ids)
                or not all(isinstance(rule_id, str) for rule_id in order)
                or set(order) != expected_ids
            ):
                return None
            summary.encode("utf-8")
            return Explanation(summary.strip(), tuple(order))
        except (OSError, HTTPException, ValueError, KeyError, TypeError, RecursionError):
            # Provider errors can contain request details. Keep them out of logs and reports.
            return None
