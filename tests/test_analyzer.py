import json
from pathlib import Path

import pytest

from app.analyzer.engine import MAX_POLICY_BYTES, PolicyValidationError, analyze_policy

FIXTURES = Path(__file__).with_name("fixtures")


@pytest.mark.parametrize(
    ("rule_id", "index", "sid", "severity"),
    [
        ("PL001", 0, "FullAccess", "Critical"),
        ("PL002", 1, "PassAnyRole", "High"),
        ("PL003", 2, "EditPermissions", "High"),
        ("PL004", 3, "ReadWriteAllData", "High"),
        ("PL005", 4, "ReadAnySecretOrDecrypt", "High"),
    ],
)
def test_rules(rule_id: str, index: int, sid: str, severity: str) -> None:
    bad = analyze_policy((FIXTURES / "bad-policy.json").read_bytes())
    good = analyze_policy((FIXTURES / "good-policy.json").read_bytes())
    finding = next(
        finding for finding in bad.findings
        if finding.id == rule_id and finding.statement_index == index
    )
    assert finding.statement_sid == sid
    assert finding.severity == severity
    assert finding.title and finding.why_it_matters and finding.fix
    assert all(finding.id != rule_id for finding in good.findings)


def test_scores_and_summary() -> None:
    data = (FIXTURES / "bad-policy.json").read_bytes()
    bad = analyze_policy(data)
    assert bad == analyze_policy(data.decode())
    assert bad.risk_score == 100
    assert bad.severity_summary == {"Critical": 1, "High": 8, "Medium": 2, "Low": 1}
    good = analyze_policy((FIXTURES / "good-policy.json").read_bytes())
    assert good.risk_score == 0
    assert good.findings == ()
    assert sum(good.severity_summary.values()) == 0


@pytest.mark.parametrize(
    ("action", "resource", "ids"),
    [
        ("IAM:PassRol?", "*", {"PL001", "PL002"}),
        ("iam:Attach*Policy", "arn:aws:iam::123456789012:role/demo", {"PL001", "PL003"}),
        ("s3:*", "arn:aws:s3:::policylens-example-data", {"PL001", "PL004"}),
        ("s3:GetObjectVersion", "*", {"PL001", "PL004"}),
        ("s3:GetObject", "arn:aws:s3:::policylens-example-data/training/*", {"PL001"}),
        ("s3:ListAllMyBuckets", "*", {"PL001"}),
        ("KMS:Decryp?", "arn:aws:kms:us-east-1:123456789012:key/*", {"PL001", "PL005"}),
        ("kms:Decrypt", "arn:aws:kms:*:123456789012:*", {"PL001", "PL005"}),
        ("secretsmanager:GetSecretValue", "*", {"PL001", "PL005"}),
        ("sagemaker:DescribeTrainingJob", "*", {"PL001"}),
    ],
)
def test_single_statement(action: str, resource: str, ids: set[str]) -> None:
    report = analyze_policy(json.dumps({
        "Statement": {"Effect": "Allow", "Action": action, "Resource": resource},
    }))
    assert {finding.id for finding in report.findings} == ids
    assert all(finding.statement_index == 0 and finding.statement_sid is None
               for finding in report.findings)
    assert report.risk_score == sum(
        report.severity_summary[level] * weight
        for level, weight in [("High", 20), ("Medium", 10), ("Low", 5)]
    )


def test_deny_and_exclusions() -> None:
    report = analyze_policy(json.dumps({"Statement": [
        {"Effect": "Deny", "Action": "*", "Resource": "*"},
        {"Effect": "Allow", "NotAction": "iam:PassRole", "Resource": "*"},
        {"Effect": "Allow", "Action": "kms:Decrypt", "NotResource": "arn:aws:kms:us-east-1:123456789012:key/demo"},
    ]}))
    assert [(item.id, item.statement_index) for item in report.findings] == [
        ("PL001", 1), ("PL001", 2),
    ]


@pytest.mark.parametrize("policy", [
    b"\xff",
    "{",
    "[]",
    '{"Statement": NaN}',
    '{"Statement": [], "Statement": []}',
    '{"Statement": []}',
    '{"Statement": [null]}',
    '{"Statement": {"Effect": "Allow", "Action": [], "Resource": "*"}}',
    '{"Statement": {"Effect": "Allow", "Action": "iam:[a]", "Resource": "*"}}',
    '{"Statement": {"Effect": "Allow", "Action": "*", "Resource": [null]}}',
    '{"Statement": {"Effect": "Allow", "Action": "*", "NotAction": "*", "Resource": "*"}}',
    '{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": []}}',
])
def test_invalid_policy(policy: str | bytes) -> None:
    with pytest.raises(PolicyValidationError):
        analyze_policy(policy)


def test_size_limit_counts_utf8_bytes() -> None:
    with pytest.raises(PolicyValidationError, match="64 KiB"):
        analyze_policy("é" * (MAX_POLICY_BYTES // 2 + 1))
