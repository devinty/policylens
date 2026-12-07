import json
import re

import pytest

from app import create_app
from app.analyzer.engine import analyze_policy
from app.demo import DEMO_DIRECTORY, load_demo_policies

EXPECTED_RULES = {
    "bedrock-service-admin": "PL001",
    "s3-wildcard-actions": "PL001",
    "sagemaker-pass-any-role": "PL002",
    "policy-version-editor": "PL003",
    "iam-user-policy-attachment": "PL003",
    "training-data-read-all": "PL004",
    "artifact-delete-all": "PL004",
    "secrets-reader-all": "PL005",
    "kms-decrypt-all": "PL005",
    "model-invoke-no-boundary": "PL006",
    "training-job-no-boundary": "PL006",
    "bedrock-any-foundation-model": "PL007",
    "bedrock-stream-any-profile": "PL007",
    "sagemaker-create-any-job": "PL008",
    "sagemaker-create-all-job-names": "PL008",
}


@pytest.mark.parametrize(("slug", "rule_id"), EXPECTED_RULES.items())
def test_demo_policy(slug: str, rule_id: str) -> None:
    demo = load_demo_policies()[slug]
    assert demo["description"] and len(demo["description"].splitlines()) == 1
    assert set(re.findall(r":([0-9]{12}):", demo["policy"])) <= {"123456789012"}
    report = analyze_policy(demo["policy"])
    assert rule_id in {finding.id for finding in report.findings}
    assert report.risk_score > 0


def test_demo_picker_exposes_all_fixtures(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "")
    client = create_app().test_client()
    page = client.get("/").get_data(as_text=True)
    assert "Load demo policy" in page
    assert client.get("/static/demo.js").status_code == 200
    embedded = re.search(r'<script id="demo-policies" type="application/json">(.*?)</script>', page)
    assert embedded is not None
    demos = json.loads(embedded[1])
    assert demos == load_demo_policies()
    assert len(demos) == 15
    assert demos.keys() == EXPECTED_RULES.keys() == {path.stem for path in DEMO_DIRECTORY.glob("*.json")}
    for slug in demos:
        assert f'<option value="{slug}">' in page

    response = client.post("/analyze", data={"policy": demos["secrets-reader-all"]["policy"]})
    assert response.status_code == 200
    assert b"Unrestricted secret reads or decryption" in response.data
