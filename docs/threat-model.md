# PolicyLens threat model

```mermaid
flowchart LR
    User["Browser or API client"] -->|"TLS at hosting edge"| Edge["Hosting proxy"]
    Edge -->|"Policy JSON, up to 256 KiB per policy by default"| Flask["Flask request handler"]
    Flask --> Analyzer["Local IAM analysis"]
    Analyzer --> Report["Grouped findings, score and statement references"]
    Report --> Flask
    Flask -->|"HTML, JSON or SARIF"| User
    User -->|"Report text and export format"| Export["Markdown or PDF renderer"]
    Export -->|"Attachment"| User
    Report -->|"Optional aggregate rule metadata"| Budget["Shared minute budget"]
    Budget -->|"Bounded requests with server-side key"| Provider["LLM provider"]
    Provider -->|"Explanation"| Flask
    CI["GitHub runner"] -->|"Policy file from checkout"| Analyzer
    CI -->|"SARIF artifact and check result"| GitHub["GitHub Actions"]
```

Policy documents can reveal account IDs, resource names, and security controls.
Other assets include generated reports, provider credentials, CPU, memory, and
provider quota. The browser, repository checkout, and returned provider text
are untrusted inputs. The hosting proxy and optional provider are separate
trust boundaries.

| Threat | Current control | Residual risk |
| --- | --- | --- |
| Policy or credential disclosure | Analysis uses request-local data. Responses prohibit caching, and provider prompts contain aggregated findings. | Downloads, CI artifacts, and proxy logs have separate access boundaries. |
| Repeated requests exhaust workers | Policy files are capped at a configurable 256 KiB by default. Reports group repeated findings. Provider calls share a per-host budget. | Analysis and export still execute per request. Public deployments need independent traffic controls. |
| Handcrafted export exhausts PDF rendering | The export endpoint bounds the request and PDF work and can require signed report text. | Local mode accepts unsigned text for compatibility, and rendering work grows with that text. |
| Script or prompt injection | Jinja escapes policy text. Markdown escapes user IDs and provider text. Provider prompts omit policy text and returned rule IDs are checked. | Browser extensions can read page content, and model explanations can be inaccurate. |
| Findings are mistaken for effective access | Each finding identifies the grant and review context. | Omitted policies and runtime conditions can change the outcome. |
| CI processes untrusted pull requests | The reusable workflow requests read-only repository permissions and uses no AWS or LLM credentials. | Treat pull-request workflow code and artifacts as untrusted. |
