import io
import json
import logging
from urllib.error import URLError
from urllib.request import Request

import pytest

from app import create_app
from app.analyzer.engine import analyze_policy
from app.llm import explain

POLICY = json.dumps({"Statement": [
    {
        "Sid": "PRIVATE_POLICY_MARKER",
        "Effect": "Allow",
        "Action": "iam:PassRole",
        "Resource": "*",
    },
    {
        "Effect": "Allow",
        "Action": "iam:PassRole",
        "Resource": ["*", "arn:aws:iam::123456789012:role/example-input-only"],
    },
]})
ORDER = ["PL002", "PL006", "PL001"]


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("LLM_PROVIDER", "LLM_MODEL", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.setenv(name, "")


@pytest.mark.parametrize(("provider", "key_name", "host", "default_model"), [
    ("openai", "OPENAI_API_KEY", "api.openai.com", "gpt-4.1-mini"),
    ("anthropic", "ANTHROPIC_API_KEY", "api.anthropic.com", "claude-haiku-4-5"),
])
def test_provider_contract_and_privacy(
    monkeypatch: pytest.MonkeyPatch, provider: str, key_name: str, host: str, default_model: str,
) -> None:
    monkeypatch.setenv("LLM_PROVIDER", provider)
    monkeypatch.setenv(key_name, "test-placeholder")
    answer = json.dumps({"summary": "Restrict which roles the workload may pass.", "remediation_order": ORDER})
    requests = []

    def provider_response(request: Request, timeout: int) -> io.BytesIO:
        assert request.host == host
        assert timeout == 8
        assert request.data is not None
        body = json.loads(request.data)
        requests.append(body)
        if provider == "openai":
            assert request.get_header("Authorization") == "Bearer test-placeholder"
            assert body["store"] is False
            assert request.selector == "/v1/responses"
            findings_json = body["input"]
            result = {"output": [
                {"type": "reasoning"},
                {"type": "message", "content": [{"type": "output_text", "text": answer}]},
            ]}
        else:
            assert request.get_header("X-api-key") == "test-placeholder"
            assert request.get_header("Anthropic-version") == "2023-06-01"
            assert request.selector == "/v1/messages"
            findings_json = body["messages"][0]["content"]
            result = {"content": [{"type": "text", "text": answer}]}
        metadata = json.loads(findings_json)
        assert {item["id"] for item in metadata} == set(ORDER)
        assert all(set(item) == {"id", "title", "severity", "count"} for item in metadata)
        assert all(item["count"] == 2 for item in metadata)
        assert b"PRIVATE_POLICY_MARKER" not in request.data
        assert b"arn:aws:" not in request.data
        return io.BytesIO(json.dumps(result).encode())

    monkeypatch.setattr(explain, "urlopen", provider_response)
    for override in ("", "example-model-override"):
        monkeypatch.setenv("LLM_MODEL", override)
        explainer = explain.Explainer.from_env()
        assert explainer is not None
        assert explainer.explain(analyze_policy(POLICY).findings) == explain.Explanation(
            "Restrict which roles the workload may pass.", tuple(ORDER),
        )
        assert requests[-1]["model"] == (override or default_model)
    assert len(requests) == 2


@pytest.mark.parametrize("provider", ["", "openai", "anthropic", "unknown"])
def test_no_selected_key_skips_provider(monkeypatch: pytest.MonkeyPatch, provider: str) -> None:
    monkeypatch.setenv("LLM_PROVIDER", provider)
    other_key = "ANTHROPIC_API_KEY" if provider == "openai" else "OPENAI_API_KEY"
    monkeypatch.setenv(other_key, "test-placeholder")

    def unexpected_request(*args: object, **kwargs: object) -> None:
        pytest.fail("The provider must not be called.")

    monkeypatch.setattr(explain, "urlopen", unexpected_request)
    app = create_app()
    assert app.config["LLM_EXPLAINER"] is None
    response = app.test_client().post("/analyze", data={"policy": POLICY})
    assert response.status_code == 200
    assert b"Risk score" in response.data
    assert b"AI explanation" not in response.data


@pytest.mark.parametrize("answer", [
    "not JSON",
    '{"summary": "", "remediation_order": ["PL002", "PL006", "PL001"]}',
    '{"summary": "Summary", "remediation_order": ["PL002", "PL006", "PL999"]}',
    '{"summary": "Summary", "remediation_order": ["PL002", "PL006", "PL006"]}',
    '{"summary": "Summary", "remediation_order": ["PL002"]}',
])
def test_malformed_provider_output_is_ignored(answer: str) -> None:
    explainer = explain.Explainer("example-model", "test-placeholder", lambda *_: answer)
    assert explainer.explain(analyze_policy(POLICY).findings) is None


def test_route_renders_escaped_explanation_and_keeps_score() -> None:
    app = create_app()
    app.config["LLM_EXPLAINER"] = explain.Explainer(
        "example-model", "test-placeholder",
        lambda *_: json.dumps({"summary": "<script>Unsafe</script>", "remediation_order": ORDER}),
    )
    client = app.test_client()
    assert b"severities, and counts" in client.get("/").data
    response = client.post("/analyze", data={"policy": POLICY})
    assert response.status_code == 200
    assert response.cache_control.no_store
    from app.analyzer.engine import analyze_policy
    assert f"{analyze_policy(POLICY).risk_score}<span".encode() in response.data
    assert b"AI explanation" in response.data
    assert response.data.index(b"(PL002)") < response.data.index(b"(PL006)") < response.data.index(b"(PL001)")
    assert b"<script>Unsafe</script>" not in response.data
    assert b"&lt;script&gt;Unsafe&lt;/script&gt;" in response.data


def test_provider_failure_preserves_report_without_logging(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-placeholder")

    def error(*args: object, **kwargs: object) -> None:
        raise URLError("provider-error-private-details")

    monkeypatch.setattr(explain, "urlopen", error)
    with caplog.at_level(logging.DEBUG):
        response = create_app().test_client().post("/analyze", data={"policy": POLICY})
    assert response.status_code == 200
    assert b"AI explanation is unavailable" in response.data
    assert b"PassRole on all roles" in response.data
    assert b"provider-error-private-details" not in response.data
    for marker in ("provider-error-private-details", "PRIVATE_POLICY_MARKER", "test-placeholder"):
        assert marker not in caplog.text


def test_empty_findings_skip_provider() -> None:
    def unexpected_call(*args: str) -> str:
        pytest.fail("Empty findings must not be sent to the provider.")

    explainer = explain.Explainer("example-model", "test-placeholder", unexpected_call)
    assert explainer.explain(()) is None
