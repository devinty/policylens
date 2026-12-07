"""Accept policy submissions and render their reports."""

from flask import Blueprint, Response, abort, current_app, make_response, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

from .analyzer.engine import MAX_POLICY_BYTES, PolicyValidationError, analyze_policy
from .exports import markdown_report, pdf_report
from .llm.explain import Explainer

policies = Blueprint("policies", __name__)
MAX_EXPORT_BYTES = 16 * 1024 * 1024


@policies.after_request
def prevent_caching(response: Response) -> Response:
    """Keep reports out of browser and proxy caches."""
    response.cache_control.no_store = True
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@policies.get("/")
def index() -> str:
    """Show the policy submission form."""
    return render_template("index.html")


@policies.errorhandler(RequestEntityTooLarge)
def oversized_policy(_: RequestEntityTooLarge) -> Response:
    """Return a form error for oversized requests or inputs."""
    return make_response(render_template("index.html", error="Policy JSON must be 64 KiB or less."), 413)


@policies.post("/analyze")
def analyze() -> Response | str:
    """Validate a single pasted or uploaded policy and render findings."""
    pasted = request.form.getlist("policy")
    uploads = request.files.getlist("policy_file")
    text = pasted[0] if pasted else ""
    upload = uploads[0] if uploads and uploads[0].filename else None
    if len(pasted) > 1 or len(uploads) > 1 or bool(text.strip()) == (upload is not None):
        return make_response(render_template("index.html", error="Paste JSON or upload one file."), 400)

    data = upload.stream.read(MAX_POLICY_BYTES + 1) if upload is not None else text.encode("utf-8")
    if len(data) > MAX_POLICY_BYTES:
        raise RequestEntityTooLarge()
    try:
        report = analyze_policy(data)
    except PolicyValidationError as error:
        return make_response(render_template("index.html", error=str(error)), 400)
    explainer: Explainer | None = current_app.config["LLM_EXPLAINER"]
    explanation_requested = explainer is not None and bool(report.findings)
    explanation = explainer.explain(report.findings) if explainer is not None else None
    titles = {finding.id: finding.title for finding in report.findings}
    return render_template(
        "results.html",
        report=report,
        explanation=explanation,
        explanation_unavailable=explanation_requested and explanation is None,
        finding_titles=titles,
        export_markdown=markdown_report(report, explanation),
    )


@policies.post("/export")
def export_report() -> Response:
    """Download the report submitted by the results page without retaining it."""
    request.max_content_length = MAX_EXPORT_BYTES
    request.max_form_memory_size = MAX_EXPORT_BYTES
    try:
        export_format = request.form.get("format")
        markdown = request.form.get("report", "").replace("\r\n", "\n")
    except RequestEntityTooLarge:
        return make_response("The report is too large to export.", 413)
    if export_format not in ("md", "pdf") or not markdown.startswith("# PolicyLens risk report\n"):
        abort(400, description="Submit a report and choose Markdown or PDF.")

    if export_format == "pdf":
        response = Response(pdf_report(markdown), mimetype="application/pdf")
    else:
        response = Response(markdown, mimetype="text/markdown")
    response.headers.set("Content-Disposition", "attachment", filename=f"policylens-report.{export_format}")
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response
