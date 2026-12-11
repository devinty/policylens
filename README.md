# PolicyLens

PolicyLens reviews AWS IAM permissions policies for AI and ML workloads. It
helps small teams triage broad access to Bedrock models, SageMaker training jobs,
S3 training data, KMS keys, and Secrets Manager.

> **Screenshot placeholder:** Policy risk report for `tests/fixtures/bad-policy.json`.

## Features

- Paste a policy or upload one UTF-8 JSON file up to 64 KiB. JavaScript shows
  the pasted policy size as you edit or load a demo.
- The analyzer and report use a Material 3 theme that follows your light or
  dark appearance setting.
- Get deterministic findings with severity, affected statement, rationale, and
  an example least-privilege IAM policy.
- Review a 0–100 risk score and a count of findings by severity.
- Download reports as Markdown or PDF.
- Optionally get a plain-English summary and suggested remediation order from
  OpenAI or Anthropic. The core report works without a key.

## Quickstart

Run from the repository root in fish with Python 3.12.

```fish
python3.12 -m venv .venv
source .venv/bin/activate.fish
python -m pip install -r requirements.txt
python -m flask --app app run
```

Open `http://127.0.0.1:5000` and choose **Load demo policy** to select one of
15 synthetic policies. Each demo explains its main flaw before you run the
analysis. Upload `tests/fixtures/bad-policy.json` to see all eight rules or use
`tests/fixtures/good-policy.json` for a zero-finding report. Use **Download Markdown** or
**Download PDF** on the results page. Markdown preserves Unicode. PDF uses
built-in fonts and replaces unsupported glyphs.

Run tests with `python -m pytest -q`. Provider calls are mocked.

### Docker

```fish
docker build -t policylens .
docker run --rm -p 127.0.0.1:5000:10000 policylens
```

Open `http://127.0.0.1:5000`. The image starts Gunicorn as a non-root user and
listens on `0.0.0.0:$PORT`, defaulting to port 10000. To enable AI explanations
locally, add `--env-file .env` before the image name in the run command.

### Deploy to Render

1. Create a **Web Service** in the Render dashboard and connect your GitHub
   account. Select the PolicyLens repository and the `main` branch.
2. Choose **Docker** as the runtime. Use the repository root as the build
   context and the root `Dockerfile`. Leave **Docker Command** blank to use the
   image command.
3. Set the health check path to `/`. Render provides `PORT`. For optional AI
   explanations, enter the variables below in the service's environment settings.
4. Deploy, open the assigned HTTPS URL, and submit the synthetic bad fixture.
   Check that the score, findings, and both downloads work.

See [Docker on Render](https://render.com/docs/docker) and
[Render web services](https://render.com/docs/web-services).

### Optional AI explanations

For local Flask runs, copy `.env.example` to `.env` and fill in the relevant
values. Restart Flask after changes.

| Variable | Value |
| --- | --- |
| `LLM_PROVIDER` | `openai` or `anthropic`. Leave blank to disable explanations. |
| `OPENAI_API_KEY` | Key for OpenAI only. |
| `ANTHROPIC_API_KEY` | Key for Anthropic only. |
| `LLM_MODEL` | Optional override. Defaults are `gpt-4.1-mini` and `claude-haiku-4-5`, respectively. |

The deterministic report stays available if the selected provider has no key,
returns an invalid response, or is unavailable.

## Rules

| ID | Flags | Severity |
| --- | --- | --- |
| PL001 | Wildcard actions or resources, or exclusion-based permissions | Low–Critical |
| PL002 | `iam:PassRole` with `Resource: "*"` | High |
| PL003 | IAM permission or credential changes, such as policy attachment or version changes | High |
| PL004 | Broad S3 permissions or data access across all buckets | High |
| PL005 | `secretsmanager:GetSecretValue` or `kms:Decrypt` without named resources | High |
| PL006 | Sensitive actions with neither a recognized MFA check nor a source IP, VPC, or VPC endpoint check | Medium |
| PL007 | Unscoped `bedrock:InvokeModel` or streaming model invocation | High |
| PL008 | Unscoped `sagemaker:CreateTrainingJob` | High |

The analyzer reviews individual Allow statements. It flags `NotAction` and
`NotResource` without expanding their complements. Effective access depends on
conditions, explicit denies, and other policy layers. Some AWS actions require
a wildcard resource. Review findings and adapt each example to the workload
while preserving existing restrictions.

### Risk score

`score = min(100, 40 × Critical + 20 × High + 10 × Medium + 5 × Low)`

Each term counts findings at that severity. A rule contributes at most one
finding per statement, and different rules can flag the same statement. One
High and two Low findings score 30. Zero findings score 0. Use the score to
triage findings.

## Privacy

PolicyLens processes policies and generates reports in memory. The app does
not log or persist policy contents and uses no database. Optional provider
requests contain only aggregate rule IDs, titles, severities, and counts.
Policy JSON, statement IDs, ARNs, and remediation snippets stay out of those
requests. OpenAI requests set `store` to `false`. Flask serves the stylesheet and JavaScript locally.

## Roadmap

- Evaluate a rule that flags SageMaker training jobs without a network isolation requirement.
- Expand fixture coverage for cross-region Bedrock inference profiles.

## Suggested GitHub metadata

**Description:** AI-workload IAM policy risk analyzer

**Topics:** `aws`, `iam`, `cloud-security`, `policy-analysis`, `bedrock`,
`sagemaker`, `flask`

## License

[MIT](LICENSE)
