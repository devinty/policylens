# Security-engine maturity report

## Audit and implementation order

The baseline was commit `dadfedc`. Its 162 tests passed on Python 3.12.
The audit covered the deterministic rules, Deny handling, trust analysis,
policy diff, scoring, UI, exports, API, CLI, and workflows. The app already
had grouped reports, an offline engine, and a reusable SARIF review gate.
The prioritized gaps were additive score saturation, the 64 KiB ceiling,
limited IAM semantics, and the absence of reproducible labels and AWS metadata.

Work proceeded from baseline measurement to an offline metadata snapshot,
corrections to rule decisions, optional AWS comparison, scoring, input and
export limits, and application controls. The benchmark demonstrates two
specific detection fixes. Bedrock catalog listing required a wildcard resource
and produced an extraneous PL001. Batch secret retrieval lacked a finding
despite the potential data access when supporting grants exist.

## Labeled results

| Version | Split | Cases | Accepted | TP / FP / FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | development | 27 | 23 | 24/1/0 | 96.00% | 100.00% | 0.9796 |
| Baseline | holdout | 8 | 8 | 5/0/1 | 100.00% | 83.33% | 0.9091 |
| Updated | development | 27 | 24 | 24/0/0 | 100.00% | 100.00% | 1.0000 |
| Updated | holdout | 8 | 8 | 6/0/0 | 100.00% | 100.00% | 1.0000 |

This 35-policy seed corpus has authored labels and a published holdout. The
figures cover explicit case/rule labels only. They do not establish performance
on arbitrary IAM policies. The 200-case independently reviewed target remains
open. The [baseline JSON](../benchmarks/baseline.json) and
[updated JSON](../benchmarks/results.json) include per-rule metrics, unlabeled
observations, acceptance decisions, scores, and single-run timings.

Three deliberately invalid cases were rejected as expected. The 106,053-byte AWS
ReadOnlyAccess fixture previously exceeded the 64 KiB cap and now parses.
Expected validity matched 34 of 35 cases at baseline and 35 of 35 afterward.
The historical EC2 read-only score of 20 under additive scoring is 5 in version
2.0. All four Low matches remain visible. [Scoring details](scoring-methodology.md)

## Performance and verification

These are seven warmed offline iterations per case on the local Linux
development host using Python 3.12. The separate tracemalloc run measures
Python allocations and excludes process RSS and report rendering. The near-limit
case repeats 5,500 statements.

| Case | Bytes | Matches | Groups | Median ms | Max ms | Peak Python MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| small | 606 | 4 | 1 | 0.384 | 0.491 | 0.02 |
| medium | 13,719 | 61 | 11 | 7.469 | 9.057 | 0.14 |
| large | 106,053 | 5 | 3 | 70.820 | 71.803 | 0.68 |
| near limit repeated | 258,515 | 60,500 | 11 | 215.304 | 609.724 | 14.73 |

Run `python -m benchmarks.evaluate --output benchmarks/results.json` for the
labeled benchmark and `python -m benchmarks.performance` for the timed inputs.
The final suite passed 170 tests on Python 3.12.16 and 3.13.18. Combined
application and benchmark line coverage was 89% on both versions. Application
line coverage was 92.9% at baseline and 95.8% afterward.
A local Chromium session verified the CSP-enabled interface and signed PDF
export. The AWS comparison test exercised pagination and classification using
a fake client. A live AWS comparison and hosted execution of the new test
workflow remain unverified.

## Production readiness

The release supports preliminary offline review with analyst oversight.
Public deployment still needs independent traffic controls and a dependency
and deployment security review. Next validate a larger independently reviewed
cohort and a private holdout, then compare mapped cases with a dedicated AWS
profile. Metadata does not resolve request context or supply effective access.
