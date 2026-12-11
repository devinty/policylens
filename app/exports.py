"""Render downloadable reports in memory."""

import re
from html import unescape

from fpdf import FPDF

from .analyzer.engine import Report
from .llm.explain import Explanation

MARKDOWN_PUNCTUATION = re.compile(r"[\\`*_{}\[\]()<>#+.!|~&:\-]")


def _markdown_text(value: str) -> str:
    """Keep statement IDs and model output as literal, single-line text."""
    return MARKDOWN_PUNCTUATION.sub(lambda match: f"&#{ord(match[0])};", " ".join(value.split()))


def markdown_report(
    report: Report, explanation: Explanation | None = None, *, title: str | None = None,
    empty_message: str = "The current rules found no issues in this policy.",
) -> str:
    """Return Markdown with the same findings and explanation as the HTML report."""
    lines = ["# PolicyLens risk report", "", f"Risk score: {report.risk_score} / 100", "",
             "## Severity summary", ""]
    if title:
        lines[2:2] = [f"## {title}", ""]
    lines.extend(f"- {severity}: {count}" for severity, count in report.severity_summary.items())

    if explanation is not None:
        titles = {finding.id: finding.title for finding in report.findings}
        lines.extend(["", "## AI explanation", "", _markdown_text(explanation.summary), "",
                      "### Suggested remediation order", ""])
        lines.extend(
            f"{index}. {titles[rule_id]} ({rule_id})"
            for index, rule_id in enumerate(explanation.remediation_order, start=1)
        )

    if report.coverage_notes:
        lines.extend(["", "## Coverage", ""])
        lines.extend(f"- {_markdown_text(note)}" for note in report.coverage_notes)
    lines.extend(["", "## Findings", "",
                  "The report reflects the supplied policy. Effective access can also depend on other policy layers."])
    if report.findings:
        lines.extend(["", "Adapt the example policies to your workload and preserve existing restrictions."])
    else:
        lines.extend(["", empty_message])

    for group in report.finding_groups:
        finding = group.finding
        statement = group.statement_label
        if len(group.statement_numbers) == 1 and finding.statement_sid:
            statement += f" · {_markdown_text(finding.statement_sid)}"
        if finding.related_statement_index is not None:
            statement += f" · PassRole in statement {finding.related_statement_index + 1}"
        lines.extend([
            "", f"### {finding.id} · {finding.title}", "",
            f"- Severity: {finding.severity}",
            f"- Affected: {statement}", "",
            f"Why it matters: {finding.why_it_matters}", "",
            f"Least-privilege fix: {finding.fix}", "",
            "Example IAM policy:", "", "```json", finding.fix_snippet, "```",
        ])
    if report.grouped_statement_sids:
        lines.extend(["", "### Statement IDs", ""])
        lines.extend(
            f"- Statement {number} · {_markdown_text(sid)}"
            for number, sid in report.grouped_statement_sids.items()
        )
    return "\n".join(lines) + "\n"


def pdf_report(markdown: str) -> bytes:
    """Lay out the report as plain text with headings and monospaced examples."""
    pdf = FPDF()
    pdf.set_title("PolicyLens risk report")
    pdf.core_fonts_encoding = "cp1252"
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()

    in_example = False
    for line in markdown.splitlines():
        if line in ("```json", "```"):
            in_example = line == "```json"
            continue
        if not line.strip():
            pdf.ln(2.5)
            continue
        if in_example:
            pdf.set_font("Courier", size=8)
            height = 3.8
        elif line.startswith(("# ", "## ", "### ")):
            heading, _, line = line.partition(" ")
            pdf.set_font("Helvetica", "B", {1: 19, 2: 14, 3: 11}[len(heading)])
            height = pdf.font_size + 2
        else:
            pdf.set_font("Helvetica", size=10)
            height = 5
        text = line if in_example else unescape(line)
        text = "".join(char if char.isprintable() else " " for char in text)
        text = text.encode("cp1252", errors="replace").decode("cp1252")
        pdf.multi_cell(w=0, h=height, text=text, new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())
