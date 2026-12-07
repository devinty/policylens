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
JSON file up to 64 KiB. Use `tests/fixtures/bad-policy.json` to see all five
rules in the report. Tailwind loads from its Play CDN for the local demo.

## Analyzer

Call `app.analyzer.engine.analyze_policy` with UTF-8 JSON text or bytes. The
limit is 64 KiB. Invalid input raises `PolicyValidationError`. Each finding
references the zero-based statement index and optional IAM `Sid`.

The five rules flag wildcard or exclusion-based permissions, wildcard
`iam:PassRole` resources, IAM permission or credential changes, broad S3
access, and unrestricted secret reads or KMS decryption. The score adds
40 per Critical, 20 per High, 10 per Medium, and 5 per Low finding, up to 100.

The analyzer reviews individual Allow statements. It leaves conditions,
explicit denies, and other policy layers out of effective-access evaluation.
It flags `NotAction` and `NotResource` without expanding their complements.
Some AWS actions require a wildcard resource, so review those findings
against the action's supported resource types.

Run the tests with `python -m pytest -q` from an activated virtual environment.
