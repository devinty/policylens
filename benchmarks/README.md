# Offline benchmark

Run from the repository root with the app dependencies installed.

```sh
python -m benchmarks.evaluate --output benchmarks/results.json
python -m benchmarks.evaluate --check
```

Labels in the manifest are authored from policy semantics and cited AWS
references. They were written before capturing the baseline for this work.
The development and holdout manifests share a file, but the evaluator reports
them separately. The holdout is public and can no longer serve as a blind
external validation set. Select and lock a fresh private holdout for independent
review before making general accuracy claims.

Each explicit case/rule label contributes one binary decision. Additional
findings appear as unlabeled and are excluded from precision, recall, and F1.
A rule's accuracy is measured against its explicitly labeled positives and
negatives. Parsing success is acceptance across all inputs. Validation accuracy
separately compares expected acceptance with actual acceptance. Expected
invalid cases carry no security labels. Timings measure local deterministic
analysis only and are hardware-dependent. The CI check rejects validity
changes and new benchmark errors relative to the recorded snapshot.

This seed corpus uses manually authored cases and an AWS managed-policy
snapshot. It has not received independent review. The 200-policy goal remains
open. See the [public-policy evaluation](../docs/policy-evaluation.md) for
the separate AWS managed-policy cohort.

## Optional AWS comparison

Install boto3 separately, and use a minimally privileged named AWS profile.

```sh
python -m benchmarks.access_analyzer --profile policy-review --region us-east-1 policy.json
python -m benchmarks.access_analyzer --profile policy-review --region us-east-1 --old previous.json policy.json
```

The comparator sends the selected documents to AWS. The second command invokes
CheckNoNewAccess, which can incur charges. Equivalence is limited to the
explicit issue-code mappings in the comparator, at policy level. Other AWS and
app-specific findings are marked unsupported for comparison. The AWS
categorization is a reference and has a different severity scale.
[ValidatePolicy](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_ValidatePolicy.html) · [CheckNoNewAccess](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckNoNewAccess.html)
