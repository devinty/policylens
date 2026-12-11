# Architecture

PolicyLens is a static IAM policy reviewer for AI and ML workloads. The Flask
UI, JSON API, and CLI share the same deterministic Python engine. The Material 3
UI uses local CSS and JavaScript.

```mermaid
flowchart LR
  Browser --> Flask
  API --> Flask
  CLI --> Engine
  Flask --> Engine["Bounded parser and deterministic rules"]
  Snapshot["Bundled AWS authorization snapshot"] --> Engine
  Engine --> Scoring["Severity, triage score, coverage"]
  Scoring --> Output["HTML, JSON, SARIF, Markdown, PDF"]
  Scoring --> Aggregate["Optional rule IDs, titles, counts, severities"]
  Aggregate --> Provider["LLM provider"]
  Provider --> Output
```

Identity policies and trust policies have separate validation and rule paths.
The policy comparison compares risky grants structurally and keeps the new
policy's coverage notes. Findings remain available by statement and are grouped
for display and exports. The CLI, benchmark, and API never call an LLM. The
optional benchmark comparator contacts AWS only when explicitly invoked.

The core engineer-facing boundaries are `app/analyzer/engine.py` for validation
and rule orchestration, `permissions.py` for conservative Deny and delegation
checks, `metadata/` for official service data, and `scoring.py` for score
calculation. [IAM coverage](iam-coverage.md) · [Threat model](threat-model.md)
