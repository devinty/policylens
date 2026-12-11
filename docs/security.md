# Deployment security

The local app bounds policy size, JSON nesting, statement count, and per-field
values. It caps export and PDF input, groups repeated findings, refuses
duplicate JSON members, applies a restrictive Content Security Policy, and
forbids caching of analysis responses. Policy documents are processed locally.
The optional LLM provider receives aggregate rule metadata. The existing
SQLite file tracks provider call budget only.

An internet-facing deployment needs TLS, authentication or access controls,
proxy rate limits on analysis and exports, request-body limits consistent with
the configured policy sizes, request timeouts, and worker CPU and memory
limits. Set a strong shared `POLICYLENS_EXPORT_SECRET` across replicas so
exports require a signature from PolicyLens. The default local mode accepts
bounded unsigned exports for API compatibility. Signatures prove the app
generated the content and do not replace access control or user binding.

Keep LLM credentials in server-side secret storage and the provider budget
enabled. Its budget is per host unless externally coordinated. Keep request
bodies out of proxy logs and restrict access to downloaded reports and SARIF
artifacts. The optional AWS comparator sends the selected policy to AWS and
requires a separate named AWS profile with `access-analyzer:ValidatePolicy`
and, if requested, `access-analyzer:CheckNoNewAccess`. See AWS pricing before
enabling the latter in CI. [IAM Access Analyzer pricing](https://aws.amazon.com/iam/access-analyzer/pricing/)

The Docker image runs as non-root. Use an immutable reviewed image and
regularly audit its OS and Python dependencies. The standard test workflow
uses read-only repository permissions, disables checkout credential
persistence, and requires no AWS or LLM secrets. Pin external actions and
dependencies to reviewed versions for production workflows and keep them
updated. The [threat model](threat-model.md) records residual risks.
