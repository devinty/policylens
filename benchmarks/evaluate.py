"""Run explicitly labeled IAM benchmark cases without network or credentials."""

import argparse
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from time import perf_counter_ns

from app.analyzer.engine import PolicyValidationError, analyze_policy
from app.analyzer.review import analyze_trust

ROOT = Path(__file__).resolve().parent


def ratio(numerator, denominator):
    return round(numerator / denominator, 4) if denominator else None


def evaluate(manifest=ROOT / "expected_findings.json"):
    cases = json.loads(manifest.read_text(encoding="utf-8"))
    splits = defaultdict(list)
    for case in cases:
        if not case["reason"] or not case["references"]:
            raise ValueError(f"Missing review evidence for {case['file']}")
        expected, absent = set(case["findings"]), set(case["non_findings"])
        if expected & absent:
            raise ValueError(f"Conflicting labels for {case['file']}")
        payload = (manifest.parent / "policies" / case["file"]).read_bytes()
        start = perf_counter_ns()
        error = None
        try:
            report = analyze_trust(payload, case.get("account")) if case.get("kind") == "trust" else analyze_policy(payload)
        except PolicyValidationError as exc:
            error = str(exc)
        elapsed = perf_counter_ns() - start
        valid = error is None
        observed = {item.id for item in report.findings} if valid else set()
        if not valid or not case["valid"]:
            expected, absent = set(), set()
        splits[case["split"]].append({
            "file": case["file"], "bytes": len(payload), "valid": valid, "expected_valid": case["valid"],
            "error": error, "analysis_ms": round(elapsed / 1_000_000, 3),
            "risk_score": report.risk_score if valid else None,
            "tp": sorted(expected & observed), "fn": sorted(expected - observed),
            "fp": sorted(absent & observed), "tn": sorted(absent - observed) if valid else [],
            "unlabeled": sorted(observed - expected - absent),
        })

    results = {}
    for split, rows in splits.items():
        rules = defaultdict(Counter)
        totals = Counter()
        for row in rows:
            for outcome in ("tp", "fp", "fn", "tn"):
                for rule in row[outcome]:
                    rules[rule][outcome] += 1
                    totals[outcome] += 1
        tp, fp, fn = (totals[key] for key in ("tp", "fp", "fn"))
        results[split] = {
            "cases": len(rows), "accepted": sum(row["valid"] for row in rows),
            "parsing_success_rate": ratio(sum(row["valid"] for row in rows), len(rows)),
            "validation_accuracy": ratio(sum(row["valid"] == row["expected_valid"] for row in rows), len(rows)),
            "median_ms": statistics.median(row["analysis_ms"] for row in rows),
            "max_ms": max(row["analysis_ms"] for row in rows),
            "tp": tp, "fp": fp, "fn": fn, "tn": totals["tn"],
            "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "f1": ratio(2 * tp, 2 * tp + fp + fn),
            "per_rule": {
                rule: dict(counts, accuracy=ratio(counts["tp"] + counts["tn"], sum(counts.values())))
                for rule, counts in sorted(rules.items())
            },
            "details": rows,
        }
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", action="store_true", help="Fail on new errors relative to the checked-in snapshot")
    args = parser.parse_args()
    results = evaluate()
    if args.check:
        prior = json.loads((ROOT / "results.json").read_text())
        known = {(split, row["file"], outcome, rule)
                 for split, split_data in prior.items() for row in split_data["details"]
                 for outcome in ("fp", "fn") for rule in row[outcome]}
        for split, split_data in results.items():
            for row in split_data["details"]:
                if row["valid"] != row["expected_valid"] or any(
                    (split, row["file"], outcome, rule) not in known
                    for outcome in ("fp", "fn") for rule in row[outcome]
                ):
                    print(f"Benchmark regression: {split}/{row['file']}")
                    return 1
    output = json.dumps(results, indent=2) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    else:
        print(output, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
