import json
import subprocess
import sys

from app.analyzer.engine import analyze_policy
from app.analyzer.metadata import action_details, wildcard_required
from benchmarks.access_analyzer import validate
from benchmarks.evaluate import evaluate


def test_snapshot_and_unknown_metadata_notice():
    assert wildcard_required("bedrock:ListFoundationModels")
    assert not wildcard_required("s3:GetObject")
    assert action_details("s3:GetObject")["properties"]["IsDataPlane"] is True
    result = analyze_policy('{"Statement":{"Effect":"Allow","Action":"example:Get*","Resource":"*"}}')
    assert result.findings[0].id == "PL001"
    assert "example:get*" in result.coverage_notes[0]


def test_benchmark_and_cli(tmp_path):
    result = evaluate()
    assert set(result) == {"development", "holdout"}
    assert result["development"]["cases"] >= 20
    assert result["development"]["validation_accuracy"] == 1
    artifact = tmp_path / "result.sarif"
    run = subprocess.run(
        [sys.executable, "-m", "app.analyzer", "tests/fixtures/bad-policy.json",
         "--output", str(artifact), "--format", "sarif", "--fail-on-high"],
        capture_output=True, check=False,
    )
    assert run.returncode == 1
    sarif = json.loads(artifact.read_text())
    assert sarif["version"] == "2.1.0"
    assert any(item["level"] == "error" for item in sarif["runs"][0]["results"])


def test_optional_aws_comparison_paginates_and_classifies():
    class FakePaginator:
        def paginate(self, **request):
            assert request["policyType"] == "IDENTITY_POLICY"
            yield {"findings": [{"issueCode": "PASS_ROLE_WITH_STAR_IN_RESOURCE", "findingType": "SECURITY_WARNING"}]}
            yield {"findings": [{"issueCode": "AWS_ONLY_UNKNOWN", "findingType": "ERROR"}]}

    class FakeClient:
        def get_paginator(self, name):
            assert name == "validate_policy"
            return FakePaginator()

    output = validate(FakeClient(), '{"Statement":{"Effect":"Allow","Action":"iam:PassRole","Resource":"*"}}', "identity")
    outcomes = {row["aws_code"]: row["classification"] for row in output["comparisons"] if "aws_code" in row}
    assert outcomes == {
        "PASS_ROLE_WITH_STAR_IN_RESOURCE": "agreement",
        "AWS_ONLY_UNKNOWN": "unsupported comparison",
    }


def test_scoring_monotonic_and_banded():
    from dataclasses import replace

    from app.analyzer.engine import Finding
    from app.analyzer.scoring import risk_score

    low = Finding("PL001", "Wildcard", "Low", 0, None, "", "", "")
    high = replace(low, id="PL005", severity="High")
    critical = replace(high, id="PL001", severity="Critical")
    assert risk_score([]) == 0
    assert risk_score([low] * 10_000) == 5
    assert 40 <= risk_score([high]) < 80
    assert risk_score([high, replace(high, unrestricted_scope=True)]) > risk_score([high])
    assert risk_score([high, low]) == risk_score([high])
    assert risk_score([high, critical]) >= 80
    distinct = [replace(high, id=f"test-{index}") for index in range(50)]
    assert risk_score(distinct) == 79
    assert risk_score(distinct + [critical]) == 100


def test_policy_limit_and_json_depth(monkeypatch):
    import pytest

    from app import create_app
    from app.analyzer.engine import PolicyValidationError

    data = b'{"Statement":{"Effect":"Allow","Action":"ec2:DescribeInstances","Resource":"*"}}'
    monkeypatch.setenv("POLICYLENS_MAX_POLICY_KIB", "2")
    client = create_app().test_client()
    assert b"up to 2 KiB" in client.get("/").data
    assert client.post("/api/analyze", data=data.ljust(2048), content_type="application/json").status_code == 200
    assert client.post("/api/analyze", data=data.ljust(2049), content_type="application/json").status_code == 413
    with pytest.raises(PolicyValidationError, match="nesting levels"):
        analyze_policy(b"[" * 33 + b"0" + b"]" * 33)


def test_literal_arn_compatibility_and_variable_uncertainty():
    result = analyze_policy(json.dumps({"Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/${aws:username}/input"},
    ]}))
    assert "1 statement(s): 1" in result.coverage_notes[0]
    assert "variables were not resolved" in result.coverage_notes[1]


def test_signed_exports_refuse_altered_input(monkeypatch):
    import re
    from html import unescape

    from app import create_app

    monkeypatch.setenv("POLICYLENS_EXPORT_SECRET", "test-only-key")
    monkeypatch.setenv("LLM_PROVIDER", "")
    client = create_app().test_client()
    policy = '{"Statement":{"Effect":"Allow","Action":"ec2:DescribeInstances","Resource":"*"}}'
    result = client.post("/analyze", data={"policy": policy})
    assert "frame-ancestors 'none'" in result.headers["Content-Security-Policy"]
    assert result.headers["X-Content-Type-Options"] == "nosniff"
    html = result.get_data(as_text=True)
    report = unescape(re.search(r'<textarea name="report" hidden>(.*?)</textarea>', html, re.S)[1])
    signature = re.search(r'name="signature" value="([^"]+)"', html)[1]
    form = {"report": report.replace("\n", "\r\n"), "signature": signature, "format": "pdf"}
    response = client.post("/export", data=form)
    assert response.status_code == 200
    assert response.data.startswith(b"%PDF")
    assert client.post("/export", data=form | {"report": report + "changed"}).status_code == 400


def test_oversized_action_and_resource_patterns_are_rejected():
    import pytest

    from app.analyzer.engine import PolicyValidationError

    for key, value in (("Action", "s3:" + "x" * 256), ("Resource", "arn:aws:s3:::" + "x" * 2048)):
        statement = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", key: value}
        with pytest.raises(PolicyValidationError):
            analyze_policy(json.dumps({"Statement": statement}))
