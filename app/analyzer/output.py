"""Machine-readable reports for API and CI consumers."""

from .engine import Report
from .scoring import SCORING_VERSION


def json_report(report: Report) -> dict:
    return {
        "risk_score": report.risk_score,
        "scoring_version": SCORING_VERSION,
        "severity_summary": report.severity_summary,
        "coverage_notes": report.coverage_notes,
        "findings": [
            {
                "id": group.finding.id,
                "title": group.finding.title,
                "severity": group.finding.severity,
                "confidence": group.finding.confidence,
                "statements": group.statement_numbers,
                "related_statement": (
                    group.finding.related_statement_index + 1
                    if group.finding.related_statement_index is not None else None
                ),
                "reason": group.finding.why_it_matters,
                "fix": group.finding.fix,
            }
            for group in report.finding_groups
        ],
    }


def sarif_report(report: Report, artifact_uri: str = "policy.json") -> dict:
    levels = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
    rules = {}
    results = []
    for group in report.finding_groups:
        finding = group.finding
        rules[finding.id] = {"id": finding.id, "shortDescription": {"text": finding.title}}
        related = finding.related_statement_index
        context = group.statement_label
        if related is not None:
            context += f" · PassRole in statement {related + 1}"
        results.append({
            "ruleId": finding.id,
            "level": levels[finding.severity],
            "message": {"text": f"{context}. {finding.why_it_matters} {finding.fix}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": artifact_uri}}}],
            "properties": {"severity": finding.severity, "confidence": finding.confidence,
                           "statementNumbers": group.statement_numbers},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "PolicyLens", "rules": list(rules.values())}},
                  "results": results, "properties": {"coverageNotes": report.coverage_notes}}],
    }
