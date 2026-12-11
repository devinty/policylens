import io
import json
import re
from html import unescape
from pathlib import Path

import pytest
from flask.testing import FlaskClient

from app import create_app
from app.analyzer.engine import MAX_POLICY_BYTES, analyze_policy

FIXTURES = Path(__file__).with_name("fixtures")


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> FlaskClient:
    monkeypatch.setenv("LLM_PROVIDER", "")
    app = create_app()
    app.testing = True
    return app.test_client()


def test_form(client: FlaskClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert b'method="post" action="/analyze" enctype="multipart/form-data"' in response.data
    assert b'name="policy"' in response.data
    assert b'name="policy_file"' in response.data
    assert b"does not log or store its contents" in response.data
    assert b'<link rel="stylesheet" href="/static/theme.css">' in response.data
    assert client.get("/static/theme.css").mimetype == "text/css"


def test_pasted_policy_report(client: FlaskClient) -> None:
    policy = (FIXTURES / "bad-policy.json").read_text(encoding="utf-8")
    response = client.post(
        "/analyze",
        data={"policy": policy},
        content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert response.cache_control.no_store
    assert b"Risk score" in response.data
    assert b"100<span" in response.data
    assert b"Critical" in response.data
    assert b"Statement 2" in response.data
    assert b"PassAnyRole" in response.data
    assert b"Least-privilege fix" in response.data
    for rule_id in ("PL001", "PL002", "PL003", "PL004", "PL005", "PL006", "PL007", "PL008"):
        assert rule_id.encode() in response.data
    assert b"arn:aws:iam::123456789012:user/demo-trainer" not in response.data
    rendered = re.findall(r"<code>(.*?)</code>", response.get_data(as_text=True), re.DOTALL)
    assert [unescape(example) for example in rendered] == [
        group.finding.fix_snippet for group in analyze_policy(policy).finding_groups
    ]


def test_uploaded_policy_at_size_limit(client: FlaskClient) -> None:
    content = (FIXTURES / "good-policy.json").read_bytes()
    response = client.post(
        "/analyze",
        data={"policy_file": (io.BytesIO(content.ljust(MAX_POLICY_BYTES)), "policy.json")},
    )
    assert response.status_code == 200
    assert b"0<span" in response.data
    assert b"The current rules found no issues" in response.data


def test_repeated_findings_keep_large_upload_report_compact(client: FlaskClient) -> None:
    statement = {"Effect": "Allow", "Action": "*", "Resource": "*"}
    content = json.dumps({"Statement": [statement] * 1393}, separators=(",", ":")).encode()
    response = client.post(
        "/analyze",
        data={"policy_file": (io.BytesIO(content.ljust(MAX_POLICY_BYTES)), "policy.json")},
    )
    assert response.status_code == 200
    assert response.data.count(b'data-match-count="1393"') == 11
    assert "Statements 1–1393" in response.get_data(as_text=True)
    assert len(response.data) < MAX_POLICY_BYTES

    form = re.search(r'<textarea name="report" hidden>(.*?)</textarea>',
                     response.get_data(as_text=True), re.DOTALL)
    assert form is not None
    markdown = unescape(form[1])
    assert markdown.count("Example IAM policy:") == 11
    assert "- Critical: 1393" in markdown
    assert "Risk score: 100 / 100" in markdown


@pytest.mark.parametrize(("policy", "message"), [
    ("  ", b"Paste JSON or upload one file."),
    ("invalid-json-private-marker", b"Policy must be valid UTF-8 JSON."),
    ('{"Statement": [{"Effect": "Allow", "Action": "*"}]}',
     b"Statement 0 must have exactly one resource field."),
])
def test_invalid_submission(client: FlaskClient, policy: str, message: bytes) -> None:
    response = client.post("/analyze", data={"policy": policy})
    assert response.status_code == 400
    assert response.cache_control.no_store
    assert message in response.data
    assert b"invalid-json-private-marker" not in response.data


def test_rejects_both_sources(client: FlaskClient) -> None:
    response = client.post(
        "/analyze", data={"policy": "{}", "policy_file": (io.BytesIO(b"{}"), "policy.json")},
    )
    assert response.status_code == 400
    assert b"Paste JSON or upload one file." in response.data


def test_rejects_non_utf8_upload(client: FlaskClient) -> None:
    response = client.post(
        "/analyze", data={"policy_file": (io.BytesIO(b"\xff"), "policy.json")},
    )
    assert response.status_code == 400
    assert b"Policy must be valid UTF-8 JSON." in response.data


@pytest.mark.parametrize(("source", "size"), [
    ("paste", MAX_POLICY_BYTES + 1),
    ("upload", MAX_POLICY_BYTES + 1),
    ("upload", 384 * 1024),
])
def test_oversize(client: FlaskClient, source: str, size: int) -> None:
    data = (
        {"policy": "x" * size} if source == "paste"
        else {"policy_file": (io.BytesIO(b"x" * size), "policy.json")}
    )
    response = client.post("/analyze", data=data, content_type="multipart/form-data")
    assert response.status_code == 413
    assert response.cache_control.no_store
    assert f"Policy JSON must be {MAX_POLICY_BYTES // 1024} KiB or less.".encode() in response.data


def test_statement_identifier_is_escaped(client: FlaskClient) -> None:
    sid = "<script>alert(1)</script>"
    response = client.post("/analyze", data={"policy": json.dumps({"Statement": {
        "Sid": sid, "Effect": "Allow", "Action": "*", "Resource": "*",
    }})})
    assert response.status_code == 200
    assert sid.encode() not in response.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in response.data
