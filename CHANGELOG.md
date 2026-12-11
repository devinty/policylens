# Changelog

## Unreleased

- Added offline AWS action metadata, ARN coverage notes, a metadata refresh
  command, and lower noise for known catalog listings that require wildcard
  resources.
- Added a context-dependent batch secret result and severity bands with
  rule-level deduplication. API JSON reports scoring methodology version 2.0.
- Raised the configurable default policy limit to 256 KiB and bounded JSON
  depth, statement sizes, and PDF exports.
- Added CSP and optional report signing for stateless export verification.
- Added Python 3.12 and 3.13 CI coverage, a labeled offline benchmark with a
  holdout split, and an opt-in IAM Access Analyzer comparator.
