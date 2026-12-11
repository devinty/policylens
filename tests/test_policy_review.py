import io
import json

import pytest

from app import create_app
from app.analyzer.engine import MAX_POLICY_BYTES, analyze_policy
from app.analyzer.review import analyze_trust, compare_policies


def policy(*statements):
    return json.dumps({"Statement": statements}).encode()


def grant(action, resource="*", **fields):
    return {"Effect": "Allow", "Action": action, "Resource": resource} | fields


@pytest.mark.parametrize(("action", "rule"), [
    ("sagemaker:CreateTrainingJob", "PL101"),
    ("sagemaker:CreateProcessingJob", "PL102"),
    ("sagemaker:CreateNotebookInstance", "PL103"),
    ("lambda:CreateFunction", "PL104"),
    ("bedrock:CreateAgent", "PL105"),
])
def test_delegation_links_both_statements(action, rule):
    report = analyze_policy(policy(grant("iam:PassRole"), grant(action)))
    finding = next(item for item in report.findings if item.id == rule)
    assert finding.statement_index == 1
    assert finding.related_statement_index == 0
    assert finding.severity == "High"


def test_conservative_deny_and_service_conditions():
    passed = grant("iam:PassRole", Condition={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}})
    workload = grant("sagemaker:CreateTrainingJob")
    blocked = grant("sagemaker:CreateTrainingJob", Effect="Deny")
    conditional = blocked | {"Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}
    partial = blocked | {"Resource": "arn:aws:sagemaker:us-east-1:123456789012:training-job/demo"}
    result = analyze_policy(policy(passed, workload, conditional, partial))
    severities = {finding.id: finding.severity for finding in result.findings}
    assert severities["PL002"] == "Medium"
    assert severities["PL008"] == "High"
    assert "PL101" not in severities
    assert not {"PL008", "PL101"} & {
        f.id for f in analyze_policy(policy(grant("iam:PassRole"), workload, blocked)).findings
    }
    assert "PL007" not in {
        f.id for f in analyze_policy(policy(grant("*"), grant("bedrock:*", Effect="Deny"))).findings
    }


def test_policy_diff_handles_reordering_and_deny_removal():
    read = grant("s3:GetObject")
    train = grant("sagemaker:CreateTrainingJob")
    deny = train | {"Effect": "Deny"}
    before = policy(read, train, deny)
    assert not compare_policies(before, policy(deny, train, read | {"Sid": "Renamed"})).findings
    findings = compare_policies(before, policy(read, train)).findings
    assert "PL008" in {finding.id for finding in findings}
    assert all(finding.statement_index == 1 for finding in findings)


def test_role_trust_checks():
    github = {"Federated": "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"}
    wildcard = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": "*"}
    partner = wildcard | {"Principal": {"AWS": "arn:aws:iam::111122223333:role/partner"}}
    oidc = wildcard | {"Principal": github, "Action": "sts:AssumeRoleWithWebIdentity"}
    broad_oidc = oidc | {"Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:org/*"}}}
    assert {finding.id for finding in analyze_trust(policy(wildcard, partner, broad_oidc), "123456789012").findings} == {
        "PL201", "PL202", "PL203",
    }
    partner["Condition"] = {"StringEquals": {"sts:ExternalId": "partner-unique-id"}}
    oidc["Condition"] = {"StringEquals": {"token.actions.githubusercontent.com:sub": "repo:org/repo:ref:refs/heads/main"}}
    assert not analyze_trust(policy(partner, oidc), "123456789012").findings


def test_ai_rules_cover_all_matching_actions():
    actions = ["sagemaker:CreatePresignedNotebookInstanceUrl", "sagemaker:CreateEndpoint",
               "sagemaker:CreateProcessingJob", "bedrock:UpdateAgent",
               "bedrock:DeleteModelInvocationLoggingConfiguration"]
    assert {f.id for f in analyze_policy(policy(grant(actions))).findings} >= {
        "PL301", "PL302", "PL303", "PL304", "PL305",
    }


def test_review_forms_and_api(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "")
    client = create_app().test_client()
    assert client.get("/review").status_code == 200
    old = policy(grant("s3:GetObject", "arn:aws:s3:::demo/file"))
    new = policy(grant("iam:PassRole"), grant("sagemaker:CreateTrainingJob"))
    response = client.post("/review", data={"mode": "diff", "old_policy": (io.BytesIO(old), "old.json"),
                                           "new_policy": (io.BytesIO(new), "new.json")})
    assert response.status_code == 200
    assert b"PassRole in statement 1" in response.data
    response = client.post("/api/analyze", data=new, content_type="application/json")
    assert response.status_code == 200
    assert any(item["related_statement"] == 1 for item in response.json["findings"])
    sarif = client.post("/api/analyze?format=sarif", data=new, content_type="application/json").json
    assert sarif["version"] == "2.1.0"
    assert {result["ruleId"] for result in sarif["runs"][0]["results"]} >= {"PL101"}
    broken = client.post("/api/analyze", data=b'{"Statement":', content_type="application/json")
    assert broken.status_code == 400
    assert broken.json["error"] == "Policy must be valid UTF-8 JSON."
    assert client.post("/api/analyze", data=new).status_code == 415
    assert client.post("/api/analyze", data=b"x" * (MAX_POLICY_BYTES + 1), content_type="application/json").status_code == 413
    trust = policy({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": "*"})
    response = client.post("/review", data={"mode": "trust", "trust_policy": (io.BytesIO(trust), "trust.json")})
    assert response.status_code == 200
    assert b"Wildcard trust principal" in response.data


def test_provider_budget_shared_across_app_instances(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "")
    monkeypatch.setenv("LLM_REQUESTS_PER_MINUTE", "1")
    monkeypatch.setenv("LLM_RATE_LIMIT_DB", str(tmp_path / "budget.sqlite3"))
    monkeypatch.setattr("app.limits.time.time", lambda: 600)
    calls = []

    class Provider:
        def explain(self, findings):
            calls.append(len(findings))

    for _ in range(2):
        app = create_app()
        app.config["LLM_EXPLAINER"] = Provider()
        response = app.test_client().post("/analyze", data={"policy": policy(grant("iam:PassRole")).decode()})
        assert response.status_code == 200
    assert len(calls) == 1
