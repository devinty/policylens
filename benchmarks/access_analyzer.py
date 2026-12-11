"""Opt-in comparison against authenticated AWS IAM Access Analyzer checks."""

import argparse
import json
from pathlib import Path

from app.analyzer.engine import PolicyValidationError, analyze_policy
from app.analyzer.review import analyze_trust, compare_policies

# AWS warnings and PolicyLens severity are separate scales. These are explicit
# review-level mappings, and comparisons are at policy level, not finding location.
EQUIVALENT = {
    "PASS_ROLE_WITH_STAR_IN_RESOURCE": ("PL002", "High"),
    "PASS_ROLE_WITH_STAR_IN_ACTION_AND_RESOURCE": ("PL002", "High"),
    "MISSING_GITHUB_REPO_CONDITION_KEY": ("PL203", "High"),
    "SPECIFIC_GITHUB_REPO_AND_BRANCH_RECOMMENDED": ("PL203", "Medium"),
}


def validate(client, policy, kind):
    args = {"policyDocument": policy, "policyType": "IDENTITY_POLICY"}
    if kind == "trust":
        args.update(policyType="RESOURCE_POLICY", validatePolicyResourceType="AWS::IAM::AssumeRolePolicyDocument")
    aws_findings = [
        finding for page in client.get_paginator("validate_policy").paginate(**args)
        for finding in page["findings"]
    ]
    try:
        report = analyze_trust(policy) if kind == "trust" else analyze_policy(policy)
    except PolicyValidationError as error:
        return {"policy_lens_validation_error": str(error), "aws_findings": aws_findings}
    observed = {}
    order = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
    for finding in report.findings:
        if finding.id not in observed or order[finding.severity] > order[observed[finding.id]]:
            observed[finding.id] = finding.severity
    comparisons = []
    compared = set()
    for finding in aws_findings:
        code = finding["issueCode"]
        mapping = EQUIVALENT.get(code)
        row = {"aws_code": code, "aws_type": finding["findingType"]}
        if mapping is None:
            comparisons.append(dict(row, classification="unsupported comparison"))
            continue
        rule, reference_severity = mapping
        compared.add(rule)
        severity = observed.get(rule)
        status = "AWS-only finding"
        if severity:
            status = "agreement" if severity == reference_severity else "severity disagreement"
        comparisons.append(dict(row, classification=status, policy_lens_rule=rule, policy_lens_severity=severity))
    mapped = {rule for rule, _ in EQUIVALENT.values()}
    for rule in sorted(observed.keys() - compared):
        comparisons.append({
            "policy_lens_rule": rule, "policy_lens_severity": observed[rule],
            "classification": "PolicyLens-only finding" if rule in mapped else "unsupported comparison",
        })
    return {"comparisons": comparisons}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--type", choices=("identity", "trust"), default="identity")
    parser.add_argument("--old", type=Path, help="Optional old identity policy for CheckNoNewAccess")
    parser.add_argument("policy", type=Path)
    args = parser.parse_args()
    if args.old and args.type != "identity":
        parser.error("--old currently supports identity policies only.")
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        parser.error("Install boto3 separately for this optional comparison.")
    try:
        raw = args.policy.read_bytes().decode("utf-8")
        client = boto3.Session(profile_name=args.profile, region_name=args.region).client("accessanalyzer")
        result = validate(client, raw, args.type)
        if args.old:
            old = args.old.read_bytes().decode("utf-8")
            comparison = compare_policies(old.encode(), raw.encode())
            result["new_access"] = client.check_no_new_access(
                existingPolicyDocument=old, newPolicyDocument=raw, policyType="IDENTITY_POLICY",
            )["result"]
            result["new_or_changed_risky_grants"] = len(comparison.findings)
        print(json.dumps(result, indent=2))
    except (OSError, UnicodeError, PolicyValidationError, BotoCoreError, ClientError) as error:
        parser.exit(2, f"IAM Access Analyzer comparison failed ({type(error).__name__}).\n")


if __name__ == "__main__":
    main()
