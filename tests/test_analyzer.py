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
        ("PL006", 6, "CreateAnyTrainingJob", "Medium"),
        ("PL007", 5, "InvokeAnyFoundationModel", "High"),
        ("PL008", 6, "CreateAnyTrainingJob", "High"),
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
    example = json.loads(finding.fix_snippet)
    assert example["Version"] == "2012-10-17"
    assert all(statement["Resource"] != "*" for statement in example["Statement"])
    repaired = analyze_policy(finding.fix_snippet)
    assert all(item.id != rule_id for item in repaired.findings)
    assert all(finding.id != rule_id for finding in good.findings)


def test_scores_and_summary() -> None:
    data = (FIXTURES / "bad-policy.json").read_bytes()
    bad = analyze_policy(data)
    assert bad == analyze_policy(data.decode())
    assert bad.risk_score == 100
    assert bad.severity_summary == {"Critical": 1, "High": 16, "Medium": 10, "Low": 2}
    good = analyze_policy((FIXTURES / "good-policy.json").read_bytes())
    assert good.risk_score == 0
    assert good.findings == ()
    assert sum(good.severity_summary.values()) == 0


@pytest.mark.parametrize("count", [1, 19, 20, 21])
def test_risk_score_deduplicates_generic_findings(count: int) -> None:
    policy = {"Statement": [
        {"Effect": "Allow", "Action": "ec2:Describe*", "Resource": "*"}
        for _ in range(count)
    ]}
    report = analyze_policy(json.dumps(policy))
    assert report.severity_summary == {"Critical": 0, "High": 0, "Medium": 0, "Low": count}
    assert len(report.findings) == count
    assert report.risk_score == 5


def test_ec2_read_only_metadata_stays_in_low_band():
    actions = [
        ["ec2:Describe*", "ec2:GetSecurityGroupsForVpc"],
        "elasticloadbalancing:Describe*",
        ["cloudwatch:ListMetrics", "cloudwatch:GetMetricStatistics", "cloudwatch:Describe*"],
        "autoscaling:Describe*",
    ]
    report = analyze_policy(json.dumps({"Statement": [
        {"Effect": "Allow", "Action": action, "Resource": "*"} for action in actions
    ]}))
    assert report.risk_score == 5
    assert [(finding.id, finding.severity) for finding in report.findings] == [("PL001", "Low")] * 4


@pytest.mark.parametrize(("actions", "wildcard_severity", "sensitive_rule"), [
    (["rds:List*"], "Low", None),
    (["s3:GetBucket*"], "Low", None),
    (["cloudwatch:GetMetric*"], "Low", None),
    (["ec2:Get*"], "High", None),
    (["ec2:Describe*", "ec2:TerminateInstances"], "High", "PL403"),
    (["s3:GetObject"], "Medium", "PL004"),
    (["s3:Get*"], "High", "PL004"),
    (["secretsmanager:GetSecretValue"], "Medium", "PL005"),
    (["secretsmanager:Describe*", "secretsmanager:Get*"], "High", "PL005"),
])
def test_metadata_wildcards_keep_sensitive_reads_and_mixed_grants(actions, wildcard_severity, sensitive_rule):
    report = analyze_policy(json.dumps({"Statement": {
        "Effect": "Allow", "Action": actions, "Resource": "*",
    }}))
    severities = {finding.id: finding.severity for finding in report.findings}
    assert severities["PL001"] == wildcard_severity
    if sensitive_rule:
        assert severities[sensitive_rule] == "High"


@pytest.mark.parametrize(("rule_id", "action"), [
    ("PL005", "secretsmanager:GetSecretValue"),
    ("PL005", "kms:Decrypt"),
    ("PL007", "bedrock:InvokeModel"),
    ("PL007", "bedrock:InvokeModelWithResponseStream"),
])
def test_remediation_snippet_keeps_only_matching_action(rule_id: str, action: str) -> None:
    report = analyze_policy(json.dumps({
        "Statement": {"Effect": "Allow", "Action": action, "Resource": "*"},
    }))
    finding = next(finding for finding in report.findings if finding.id == rule_id)
    example = json.loads(finding.fix_snippet)
    assert len(example["Statement"]) == 1
    grant = example["Statement"][0]["Action"]
    assert grant in (action, [action])


@pytest.mark.parametrize(
    ("action", "resource", "ids"),
    [
        ("IAM:PassRol?", "*", {"PL001", "PL002", "PL006"}),
        ("iam:Attach*Policy", "arn:aws:iam::123456789012:role/demo", {"PL001", "PL003", "PL006"}),
        ("s3:*", "arn:aws:s3:::policylens-example-data", {"PL001", "PL004", "PL006"}),
        ("s3:GetObjectVersion", "*", {"PL001", "PL004"}),
        ("s3:GetObject", "arn:aws:s3:::policylens-example-data/training/*", {"PL001"}),
        ("s3:ListAllMyBuckets", "*", set()),
        ("KMS:Decryp?", "arn:aws:kms:us-east-1:123456789012:key/*", {"PL001", "PL005", "PL006"}),
        ("kms:Decrypt", "arn:aws:kms:*:123456789012:*", {"PL001", "PL005", "PL006"}),
        ("secretsmanager:GetSecretValue", "*", {"PL001", "PL005", "PL006"}),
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
    if not ids:
        assert report.risk_score == 0
    else:
        from app.analyzer.scoring import BANDS
        low, high = next(BANDS[level] for level, count in report.severity_summary.items() if count)
        assert low <= report.risk_score <= high


def test_deny_and_exclusions() -> None:
    report = analyze_policy(json.dumps({"Statement": [
        {"Effect": "Deny", "Action": "*", "Resource": "*",
         "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}},
        {"Effect": "Allow", "NotAction": "iam:PassRole", "Resource": "*"},
        {"Effect": "Allow", "Action": "kms:Decrypt", "NotResource": "arn:aws:kms:us-east-1:123456789012:key/demo"},
    ]}))
    assert [(item.id, item.statement_index) for item in report.findings] == [
        ("PL001", 1), ("PL401", 1), ("PL402", 1), ("PL403", 1), ("PL001", 2), ("PL006", 2),
    ]


@pytest.mark.parametrize(("condition", "expected"), [
    ({}, True),
    ({"StringEquals": {"aws:RequestedRegion": "us-east-1"}}, True),
    ({"Bool": {"aws:MultiFactorAuthPresent": "false"}}, True),
    ({"BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}}, True),
    ({"Bool": {"aws:multifactorauthpresent": True}}, False),
    ({"IpAddress": {"aws:SourceIp": ["192.0.2.0/24", "2001:db8::/32"]}}, False),
    ({"IpAddress": {"aws:SourceIp": ["192.0.2.0/24", "::/0"]}}, True),
    ({"IpAddress": {"aws:SourceIp": "invalid"}}, True),
    ({"NotIpAddress": {"aws:SourceIp": "192.0.2.0/24"}}, True),
    ({"StringEquals": {"aws:SourceVpc": "vpc-0123456789abcdef0"}}, False),
    ({"StringEquals": {"aws:SourceVpce": "vpce-0123456789abcdef0"}}, False),
    ({"ArnEquals": {
        "aws:SourceVpcArn": "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-0123456789abcdef0",
    }}, False),
    ({"StringLike": {"aws:SourceVpc": "vpc-*"}}, True),
])
def test_missing_context_conditions(condition: dict[str, object], expected: bool) -> None:
    report = analyze_policy(json.dumps({"Statement": {
        "Effect": "Allow",
        "Action": "bedrock:InvokeModel",
        "Resource": "arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-lite-v1:0",
        "Condition": condition,
    }}))
    assert {finding.id for finding in report.findings} == ({"PL006"} if expected else set())


@pytest.mark.parametrize(("action", "resource", "rule_id"), [
    ("bedrock:InvokeModel", "arn:aws:bedrock:*", "PL007"),
    ("bedrock:InvokeModelWithResponseStream", "arn:aws:bedrock", "PL007"),
    ("s3:GetObject", "arn:aws:s3::", "PL004"),
    ("s3:GetObject", "arn:aws:s3", "PL004"),
    ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:us-east-1", "PL005"),
    ("kms:Decrypt", "arn:aws-us-gov:kms:us-gov-west-1:123456789012", "PL005"),
    ("sagemaker:CreateTrainingJob", "arn:aws:sagemaker:us-east-1:123456789012", "PL008"),
])
def test_shortened_arn_matches_explicit_wildcards(action: str, resource: str, rule_id: str) -> None:
    expanded = resource + ":*" * (5 - resource.count(":"))

    def analyze(resource_pattern: str):
        return analyze_policy(json.dumps({"Statement": {
            "Effect": "Allow", "Action": action, "Resource": resource_pattern,
        }}))

    report = analyze(resource)
    assert report == analyze(expanded)
    assert {finding.id: finding.severity for finding in report.findings}[rule_id] == "High"


@pytest.mark.parametrize(("effect", "action", "resource", "expected_id"), [
    ("Allow", "bedrock:InvokeModel", "*", "PL007"),
    ("Allow", "Bedrock:InvokeModel*", "arn:aws:bedrock:*:123456789012:inference-profile/*", "PL007"),
    ("Allow", "bedrock:InvokeModelWithResponseStream", "*", "PL007"),
    ("Allow", "bedrock:InvokeModel", "arn:aws:bedrock:*::foundation-model/amazon.nova-*", None),
    ("Allow", "bedrock:InvokeModel", "arn:aws:bedrock:us-east-1:123456789012:project/*", None),
    ("Allow", "bedrock:ListFoundationModels", "*", None),
    ("Deny", "bedrock:InvokeModel", "*", None),
    ("Allow", "sagemaker:CreateTrainingJob", "*", "PL008"),
    ("Allow", "sagemaker:CreateTrainingJo?", "arn:aws:sagemaker:us-east-1:123456789012:training-job/*", "PL008"),
    ("Allow", "sagemaker:CreateTrainingJob", "arn:aws:sagemaker:us-east-1:123456789012:training-job/demo-*", None),
    ("Allow", "sagemaker:DescribeTrainingJob", "*", None),
    ("Deny", "sagemaker:CreateTrainingJob", "*", None),
])
def test_workload_resource_scope(
    effect: str, action: str, resource: str, expected_id: str | None,
) -> None:
    report = analyze_policy(json.dumps({"Statement": {
        "Effect": effect,
        "Action": [action],
        "Resource": [resource],
        "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-0123456789abcdef0"}},
    }}))
    ids = {finding.id for finding in report.findings}
    assert ids & {"PL007", "PL008"} == ({expected_id} if expected_id else set())
    assert "PL006" not in ids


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
    with pytest.raises(PolicyValidationError, match=f"{MAX_POLICY_BYTES // 1024} KiB"):
        analyze_policy("é" * (MAX_POLICY_BYTES // 2 + 1))


@pytest.mark.parametrize(("rule", "action", "resource", "expected"), [
    ("PL401", "cloudtrail:StopLogging", "arn:aws:cloudtrail:us-east-1:123456789012:trail/audit", True),
    ("PL401", "guardduty:DeleteDetector", "*", True),
    ("PL401", "config:StopConfigurationRecorder", "*", True),
    ("PL401", "cloudtrail:StartLogging", "*", False),
    ("PL401", "guardduty:GetDetector", "*", False),
    ("PL401", "config:StartConfigurationRecorder", "*", False),
    ("PL402", "STS:AssumeRole", "*", True),
    ("PL402", "sts:AssumeRole", "arn:aws:iam::123456789012:role/*", True),
    ("PL402", "sts:AssumeRole", "arn:aws:iam::123456789012:role/approved", False),
    ("PL402", "sts:GetCallerIdentity", "*", False),
    ("PL403", "ec2:TerminateInstances", "*", True),
    ("PL403", "rds:DeleteDBCluster", "*", True),
    ("PL403", "s3:DeleteBucket", "*", True),
    ("PL403", "kms:ScheduleKeyDeletion", "*", True),
    ("PL403", "s3:DeleteBucket", "arn:aws:s3:::approved-bucket", False),
    ("PL403", "ec2:DescribeInstances", "*", False),
])
def test_security_and_destructive_rules(rule, action, resource, expected):
    statement = {"Effect": "Allow", "Action": action, "Resource": resource}
    report = analyze_policy(json.dumps({"Statement": statement}))
    assert any(item.id == rule and item.severity == "High" for item in report.findings) == expected
    denied = statement | {"Effect": "Deny"}
    assert not analyze_policy(json.dumps({"Statement": [statement, denied]})).findings


def test_power_user_action_exclusions_leave_named_high_risks():
    statement = {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"}
    report = analyze_policy(json.dumps({"Statement": statement}))
    assert {"PL401", "PL402", "PL403"} <= {finding.id for finding in report.findings}
    statement["NotAction"] += ["cloudtrail:*", "guardduty:*", "config:*", "sts:AssumeRole",
                               "ec2:*", "rds:*", "s3:*", "kms:*"]
    report = analyze_policy(json.dumps({"Statement": statement}))
    assert not ({"PL401", "PL402", "PL403"} & {finding.id for finding in report.findings})


def test_unconditional_deny_all_covers_exclusions():
    report = analyze_policy(json.dumps({"Statement": [
        {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
        {"Effect": "Allow", "Action": "kms:Decrypt", "NotResource": "arn:aws:kms:us-east-1:123456789012:key/demo"},
        {"Effect": "Deny", "Action": "*", "Resource": "*"},
    ]}))
    assert not report.findings


def test_sagemaker_notresource_only_excludes_studio_resources():
    statement = {"Effect": "Allow", "Action": "sagemaker:*",
                 "NotResource": ["arn:aws:sagemaker:*:*:domain/*", "arn:aws:sagemaker:*:*:app/*"]}
    report = analyze_policy(json.dumps({"Statement": statement}))
    assert {"PL008", "PL301", "PL302", "PL303"} <= {finding.id for finding in report.findings}
    statement["NotResource"].append("arn:aws:sagemaker:*:*:training-job/*")
    report = analyze_policy(json.dumps({"Statement": statement}))
    assert "PL008" not in {finding.id for finding in report.findings}


def test_passrole_wildcard_role_path_is_high_unless_service_is_fixed():
    statement = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::*:role/*"}
    assert {f.severity for f in analyze_policy(json.dumps({"Statement": statement})).findings
            if f.id == "PL002"} == {"High"}
    statement["Condition"] = {"StringEquals": {"iam:PassedToService": "sagemaker.amazonaws.com"}}
    assert {f.severity for f in analyze_policy(json.dumps({"Statement": statement})).findings
            if f.id == "PL002"} == {"Medium"}
