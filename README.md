# PolicyLens

PolicyLens is an AWS IAM policy risk analyzer for AI and ML workloads.

## Local setup

Use Python 3.12 and run these commands from the repository root in fish.

```fish
python3.12 -m venv .venv
source .venv/bin/activate.fish
python -m pip install -r requirements.txt
python -m flask --app app run
```

Open `http://127.0.0.1:5000`. Paste an IAM permissions policy or upload a UTF-8
JSON file up to 64 KiB. Use `tests/fixtures/bad-policy.json` to see all eight
rules in the report. Tailwind loads from its Play CDN for the local demo.

Use **Download Markdown** or **Download PDF** on the results page. Both
downloads include the score, findings, remediation examples, and AI explanation
when available. PolicyLens generates downloads in memory. Markdown preserves
Unicode, and PDF uses built-in fonts with replacement characters for unsupported
glyphs.

## Analyzer

Call `app.analyzer.engine.analyze_policy` with UTF-8 JSON text or bytes. The
limit is 64 KiB. Invalid input raises `PolicyValidationError`. Each finding
references the zero-based statement index and optional IAM `Sid`.

The rules flag wildcard or exclusion-based permissions, wildcard
`iam:PassRole` resources, IAM permission or credential changes, broad S3
access, unrestricted secret reads or KMS decryption, missing request conditions
on sensitive actions, unscoped Bedrock inference, and unscoped SageMaker
training job creation.

The analyzer reviews individual Allow statements. The missing-condition rule
looks for a positive MFA, source IP, VPC, or VPC endpoint check on selected
sensitive actions. It treats either MFA or a source network check as a guard.
It does not verify effective access across conditions, explicit denies, identity
providers, or other policy layers. The Bedrock and SageMaker scope rules review
explicit resource patterns independently of conditions.
It flags `NotAction` and `NotResource` without expanding their complements.
Some AWS actions require a wildcard resource, so review those findings
against the action's supported resource types.

### Risk score

`score = min(100, 40 × Critical + 20 × High + 10 × Medium + 5 × Low)`

Each severity count is the number of findings at that level. A rule can add one
finding per statement, and different rules can flag the same statement. For
example, one High and two Low findings score 30. Zero findings score 0, and the
score caps at 100 even if more findings remain. This is a triage score.

Every finding includes a `fix_snippet` with an example IAM policy in JSON. The
examples use fake account IDs and sample resources. Adapt the example to the
affected statement and preserve any existing restrictions before applying it.

### Optional AI explanations

Copy `.env.example` to `.env` and set `LLM_PROVIDER` to `openai` or
`anthropic`. Set only the matching key (`OPENAI_API_KEY` or
`ANTHROPIC_API_KEY`). Optionally set `LLM_MODEL` to override the default
(`gpt-4.1-mini` for OpenAI, `claude-haiku-4-5` for Anthropic). Restart Flask
after changing these settings.

The selected provider receives aggregate rule IDs, titles, severities, and
counts. It provides a plain-English summary and suggested rule order. Policy
JSON, statement IDs, ARNs, and remediation snippets stay out of the provider
request. OpenAI requests set `store` to `false`.

The deterministic report and score are available without a key, when there are
no findings, or when the provider request fails. Run the tests with
`python -m pytest -q` from an activated virtual environment. Provider calls
are mocked in tests.
