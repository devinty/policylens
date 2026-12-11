import re
from html import unescape
from pathlib import Path

import pytest
from flask.testing import FlaskClient

from app import create_app
from app.analyzer.engine import analyze_policy
from app.exports import markdown_report
from app.llm.explain import Explanation

FIXTURES = Path(__file__).with_name("fixtures")


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> FlaskClient:
    monkeypatch.setenv("LLM_PROVIDER", "")
    return create_app().test_client()


def test_markdown_download_from_results(client: FlaskClient) -> None:
    policy = (FIXTURES / "bad-policy.json").read_text(encoding="utf-8")
    results = client.post("/analyze", data={"policy": policy}).get_data(as_text=True)
    form = re.search(r'<textarea name="report" hidden>(.*?)</textarea>', results, re.DOTALL)
    assert form is not None
    response = client.post("/export", data={"format": "md", "report": unescape(form[1])})
    assert response.status_code == 200
    assert response.mimetype == "text/markdown"
    assert response.headers["Content-Disposition"] == "attachment; filename=policylens-report.md"
    assert response.cache_control.no_store

    markdown = response.get_data(as_text=True)
    report = analyze_policy(policy)
    assert markdown.startswith("# PolicyLens risk report\n\nRisk score: 100 / 100\n")
    for severity, count in report.severity_summary.items():
        assert f"- {severity}: {count}" in markdown
    for group in report.finding_groups:
        finding = group.finding
        assert f"### {finding.id} · {finding.title}" in markdown
        assert f"- Affected: {group.statement_label}" in markdown
        assert finding.why_it_matters in markdown
        assert finding.fix in markdown
        assert f"```json\n{finding.fix_snippet}\n```" in markdown
    assert "Statement 2 · PassAnyRole" in markdown
    assert "arn:aws:iam::123456789012:user/demo-trainer" not in markdown


def test_markdown_empty_report() -> None:
    report = analyze_policy((FIXTURES / "good-policy.json").read_bytes())
    markdown = markdown_report(report)
    assert "Risk score: 0 / 100" in markdown
    assert "- Critical: 0" in markdown
    assert "The current rules found no issues" in markdown
    assert "Example IAM policy" not in markdown


def test_markdown_escapes_untrusted_text_and_preserves_order() -> None:
    report = analyze_policy(
        '{"Statement":{"Sid":"Example_<script>雪</script>","Effect":"Allow",'
        '"Action":"iam:PassRole","Resource":"*"}}'
    )
    explanation = Explanation(
        "First\n# [link](https://example.invalid)\n<script>alert(1)</script>",
        ("PL002", "PL006", "PL001"),
    )
    markdown = markdown_report(report, explanation)
    assert "## AI explanation" in markdown
    assert "1. PassRole on all roles (PL002)" in markdown
    assert "2. Sensitive access lacks an MFA or network condition (PL006)" in markdown
    assert "Example&#95;&#60;script&#62;雪" in markdown
    assert "<script>" not in markdown
    assert "\n# [link]" not in markdown
    assert "https://" not in markdown


@pytest.mark.parametrize(("format_name", "report"), [("txt", "# PolicyLens risk report\n"), ("md", "")])
def test_invalid_export(client: FlaskClient, format_name: str, report: str) -> None:
    response = client.post("/export", data={"format": format_name, "report": report})
    assert response.status_code == 400
