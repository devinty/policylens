"""Accept policy submissions and render their reports."""

from flask import Blueprint, Response, abort, current_app, jsonify, make_response, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

from .analyzer.engine import MAX_POLICY_BYTES, PolicyValidationError, analyze_policy
from .analyzer.output import json_report, sarif_report
from .analyzer.review import analyze_trust, compare_policies
from .exports import markdown_report, pdf_report
from .limits import take_explanation_slot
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
    if request.endpoint == "policies.api_analyze":
        return jsonify(error="Policy JSON must be 64 KiB or less."), 413
    if request.endpoint == "policies.review":
        return _review_error("Each policy JSON file must be 64 KiB or less.", 413)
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
    explanation = explainer.explain(report.findings) if explanation_requested and take_explanation_slot() else None
    titles = {finding.id: finding.title for finding in report.findings}
    return render_template(
        "results.html",
        report=report,
        explanation=explanation,
        explanation_unavailable=explanation_requested and explanation is None,
        finding_titles=titles,
        export_markdown=markdown_report(report, explanation),
    )


def _review_error(error: str, status: int) -> Response:
    return make_response(render_template("review.html", error=error), status)


def _uploaded_policy(name: str) -> bytes:
    files = request.files.getlist(name)
    if len(files) != 1 or not files[0].filename:
        raise PolicyValidationError("Choose a JSON file for each required policy.")
    data = files[0].stream.read(MAX_POLICY_BYTES + 1)
    if len(data) > MAX_POLICY_BYTES:
        raise RequestEntityTooLarge()
    return data


@policies.route("/review", methods=["GET", "POST"])
def review() -> Response | str:
    if request.method == "GET":
        return render_template("review.html")
    request.max_content_length = 2 * MAX_POLICY_BYTES + 16 * 1024
    mode = request.form.get("mode")
    try:
        if mode == "diff":
            report = compare_policies(_uploaded_policy("old_policy"), _uploaded_policy("new_policy"))
            title = "New and changed policy findings"
            empty_message = "No new or changed risky grants were found."
        elif mode == "trust":
            report = analyze_trust(_uploaded_policy("trust_policy"), request.form.get("account") or None)
            title = "Role trust findings"
            empty_message = "The current trust rules found no issues."
        else:
            return _review_error("Choose policy comparison or trust review.", 400)
    except PolicyValidationError as error:
        return _review_error(str(error), 400)
    return render_template("results.html", report=report, report_title=title, empty_message=empty_message,
                           export_markdown=markdown_report(report, title=title, empty_message=empty_message))


@policies.post("/api/analyze")
def api_analyze() -> Response:
    output = request.args.get("format", "json")
    kind = request.args.get("type", "identity")
    if output not in ("json", "sarif") or kind not in ("identity", "trust"):
        return jsonify(error="Choose json or sarif and identity or trust."), 400
    if not request.is_json:
        return jsonify(error="Send the policy as an application/json request body."), 415
    data = request.get_data(cache=False)
    if len(data) > MAX_POLICY_BYTES:
        raise RequestEntityTooLarge()
    try:
        report = analyze_trust(data, request.args.get("account")) if kind == "trust" else analyze_policy(data)
    except PolicyValidationError as error:
        return jsonify(error=str(error)), 400
    return jsonify(sarif_report(report) if output == "sarif" else json_report(report))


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
