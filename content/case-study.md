# How I Built a Cybersecurity Tool in 7 Days Using GenAI

## Problem

An AWS IAM policy can look short and still give a workload access to every model, training job, or bucket in scope. For a small team reviewing its own policies, the harder question is what to change without breaking the workload.

I built PolicyLens to make that first review easier. Paste or upload an IAM permissions policy and get a risk score, the statement behind each finding, and example IAM JSON for a narrower grant. I focused on Bedrock, SageMaker, S3, KMS, and Secrets Manager because those services cover models, training jobs, data, encryption keys, and credentials.

## Approach

I organized the work into seven build milestones and used a GenAI coding agent as a pair programmer. I specified one step at a time, from the public repo scaffold through the analyzer, UI, exports, Docker setup, and demo. Each step ended with a staged secrets scan and its own commit. Demo policies and tests used fake AWS account IDs.

The first analyzer commit added five rules and tested them against synthetic safe and risky policies. The Flask UI came next. I then added three checks for missing request conditions, unscoped Bedrock inference, and unscoped SageMaker training jobs. Once the rules were in place, I added remediation examples and optional AI explanations. The build sequence is visible in commits `d3f1166`, `35266f1`, `e87b855`, `7370116`, and `cefd970`.

## Architecture

Python 3.12 and Flask handle the browser flow. Jinja renders the form and report, and Tailwind styles the UI. The app accepts UTF-8 JSON up to 64 KiB and checks its structure before running eight deterministic rules against individual Allow statements. The report shows the affected statement, severity, rationale, and an example least-privilege fix.

The score is `min(100, 40 × Critical + 20 × High + 10 × Medium + 5 × Low)`. Each term counts findings at that severity. Two rules can flag the same statement. A score helps prioritize review, while effective AWS access still depends on conditions, explicit denies, and other policy layers.

PolicyLens processes policies in memory and has no database. Optional OpenAI or Anthropic calls receive aggregate rule IDs, titles, severities, and counts. The provider summarizes the findings and suggests a fix order. Provider tests use mocks, and the deterministic report remains available when a provider is disabled or fails. Markdown and PDF downloads include the report and any available AI summary. The PDF uses `fpdf2`. Commits `cefd970` and `cc7e27f` cover these additions.

## What Broke

Adding remediation snippets broke a route test. The test checked that the fake account ID from the input never appeared in the HTML. The remediation examples legitimately used that same fake ID. I changed the check to look for a specific ARN unique to the submitted policy and added an assertion that every displayed snippet matches the analyzer output. That preserved the original privacy check while testing the new behavior. The test changes landed in `7370116`.

The Docker daemon was unavailable in the build environment. I tested the Dockerfile’s Gunicorn command locally and confirmed that it served the app on the configured port. The image build still needed verification on a machine with Docker. The Dockerfile and Render guide landed in `200a2bb`.

## Lessons

- Make the core behavior testable before adding AI. A known policy should produce the same findings and score with or without provider credentials.
- Write tests for the property that matters. Checking for an input-only ARN was more precise than banning a fake ID that also appeared in legitimate examples.
- Give people a way to try the tool without a real policy. The 15 demo fixtures cover all eight rules, explain their main flaw, and load directly into the editor. Those fixtures also became regression tests in `2dbf945`.

## Next Steps

Build and run the Docker image, then verify policy analysis and both downloads on Render. Add more fixtures for cross-region Bedrock inference profiles and evaluate a SageMaker check for training jobs without a network isolation requirement. The landing page and feedback form are in the repo. Connecting the form and collecting feedback would help decide which checks to build next.

[PolicyLens source and local quickstart](https://github.com/devinty/policylens)
