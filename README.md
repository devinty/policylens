# PolicyLens

PolicyLens reviews AWS IAM permissions policies for AI and ML workloads. It
helps small teams triage broad access to Bedrock models, SageMaker training jobs,
S3 training data, KMS keys, and Secrets Manager.

![PolicyLens risk report for the synthetic bad-policy fixture](docs/media/risk-report.png)

[Watch the one-minute local demo](docs/media/policylens-demo.mp4).

## Features

- Paste a policy or upload one UTF-8 JSON file up to 256 KiB by default. Check pasted JSON
  syntax and see the policy size before submitting.
- The analyzer and report use a Material 3 theme that follows your light or
  dark appearance setting.
- Get deterministic findings with severity, affected statement, rationale, and
  an example least-privilege IAM policy.
- Review a 0–100 risk score, filter findings by severity, and copy example fixes.
- Download reports as Markdown or PDF.
- Optionally get a plain-English summary and suggested remediation order from
  OpenAI or Anthropic. The core report works without a key.

## Quickstart

Run from the repository root with Python 3.12. These commands call the
virtual environment's Python directly, so you can use your usual shell.

**macOS and Linux**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m flask --app app run
```

Use `python3.12` for the first command if `python3 --version` shows a different
version and Python 3.12 is installed under that name.

**Windows (PowerShell or Command Prompt)**

```text
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m flask --app app run
```

If your Windows installation uses `python` instead of the `py` launcher,
run `python -m venv .venv` with Python 3.12.

Open `http://127.0.0.1:5000` and choose **Load demo policy** to select one of
15 synthetic policies. Each demo explains its main flaw before you run the
analysis. Upload `tests/fixtures/bad-policy.json` to see examples of the core rules or use
`tests/fixtures/good-policy.json` for a zero-finding report. Use **Download Markdown** or
**Download PDF** on the results page. Markdown preserves Unicode. PDF uses
built-in fonts and replaces unsupported glyphs.

Run tests with `.venv/bin/python -m pytest -q` on macOS or Linux, or
`.\.venv\Scripts\python.exe -m pytest -q` on Windows. Provider calls are mocked.

### Docker

```text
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
returns an invalid response, or is unavailable. Provider calls share a default
budget of 12 per minute across workers on one host. Set
`LLM_REQUESTS_PER_MINUTE` to adjust the budget or to `0` to skip calls. Set
`LLM_RATE_LIMIT_DB` to a writable SQLite path shared by those workers if needed.
The database stores only a minute counter. For a multi-instance deployment,
each instance has its own budget unless configured with a shared database file.

## Policy review

Open **Compare or review trust** to upload two identity policies or a role trust
policy. Comparison reports new or changed risky grants and ignores statement
reordering and SID changes. It compares grants structurally, so it can report a
changed grant even when the change narrows the old grant. Provide the role's
owning account ID to enable the cross-account external ID check. That finding
is most relevant for third-party integrations.

A cross-statement finding identifies both the workload permission and a broad
PassRole grant that may apply. These findings depend on the role's privileges,
trust, and other deployment prerequisites. PolicyLens recognizes explicit Deny
coverage for a limited set of action and resource patterns with unconditional or
identical conditions. It retains findings when coverage is uncertain. A fixed
`iam:PassedToService` condition lowers the standalone broad PassRole finding.

## API and CI

POST the policy document as `application/json` to `/api/analyze`. The response
defaults to grouped JSON findings. Use `?format=sarif` for SARIF 2.1.0, and
`?type=trust&account=123456789012` for a role trust policy. API and CI reviews run
locally without an LLM call.

Run the CLI with the same Python interpreter used for setup.

```sh
python -m app.analyzer policy.json --format sarif --output policylens.sarif --fail-on-high
```

To gate pull requests in this repository, add a workflow such as the following
and set `policy` to the file your project ships. The reusable workflow saves
SARIF as an artifact and fails the check on High or Critical findings.

```yaml
name: Review IAM changes
on: [pull_request]
jobs:
  review:
    uses: ./.github/workflows/policy-review.yml
    with:
      policy: policies/workload.json
```

## Rules

| ID | Flags | Severity |
| --- | --- | --- |
| PL001 | Wildcard actions or resources, or exclusion-based permissions | Low–Critical |
| PL002 | Broad `iam:PassRole` on `*` or wildcard role ARNs | Medium–High |
| PL003 | IAM permission or credential changes, such as policy attachment or version changes | High |
| PL004 | Broad S3 permissions or data access across all buckets | High |
| PL005 | Broad secret retrieval, batch secret retrieval with additional prerequisites, or unscoped KMS decryption | Medium–High |
| PL006 | Sensitive actions with neither a recognized MFA check nor a source IP, VPC, or VPC endpoint check | Medium |
| PL007 | Unscoped `bedrock:InvokeModel` or streaming model invocation | High |
| PL008 | Unscoped `sagemaker:CreateTrainingJob` | High |
| PL101–PL105 | Broad PassRole paired with SageMaker training, processing, notebooks, Lambda creation, or Bedrock agent creation | High |
| PL201–PL203 | Trust wildcard, cross-account external ID, and GitHub OIDC subject checks | Medium–High |
| PL301–PL305 | Broad notebook URL, endpoint, processing, agent, and invocation logging permissions | High |
| PL401 | CloudTrail, GuardDuty, or AWS Config shutdown or deletion permissions | High |
| PL402 | `sts:AssumeRole` without a role name boundary | High |
| PL403 | Selected destructive EC2, RDS, S3 bucket, or KMS key actions on `*` | High |

The analyzer reviews grants within the supplied policy. It checks selected named
actions under `NotAction` and recognizes a limited subset of `NotResource` exclusions. Effective access depends on
conditions, explicit denies, and other policy layers. Some AWS actions require
a wildcard resource. Review findings and adapt each example to the workload
while preserving existing restrictions.

### Risk score

Version 2.0 assigns a band using the highest individual severity and
deduplicates scoring contributions by rule. Raw finding counts remain visible.
See [scoring methodology](docs/scoring-methodology.md) for the exact weights
and examples. The score prioritizes review.

## Limitations

- Input size defaults to 256 KiB per policy and can be set with
  `POLICYLENS_MAX_POLICY_KIB` from 1 to 448. The analyzer also bounds nesting,
  statements, and per-field values.
- Wildcard rules can flag intentional read-only or administrative policies.
  The score helps triage findings and does not represent effective access.
- IAM evaluation is partial. Resource policies, SCPs, permission boundaries,
  session policies, role trust, and unsupported conditions can change the outcome.
- Cross-statement findings report prerequisites visible in the input policy.
  They do not verify a reachable escalation in AWS.
- The provider budget limits LLM calls per host. Analysis and export still
  need independent traffic controls on a public deployment.

See the [architecture](docs/architecture.md), [IAM coverage](docs/iam-coverage.md),
[benchmark results](docs/benchmark-results.md), [rule guide](docs/rule-guide.md),
[public-policy evaluation](docs/policy-evaluation.md), and
[deployment security](docs/security.md).

## Privacy

PolicyLens processes policies and generates reports in memory. The app does
not log or persist policy contents. A local SQLite file stores only the optional
provider call budget. Optional provider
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
