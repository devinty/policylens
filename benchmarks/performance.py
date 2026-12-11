"""Measure warmed offline analysis latency and Python allocations."""

import json
from pathlib import Path
from statistics import median
from time import perf_counter
import tracemalloc

from app.analyzer.engine import analyze_policy

ROOT = Path(__file__).with_name("policies")


def measure(payload):
    analyze_policy(payload)
    times = []
    for _ in range(7):
        start = perf_counter()
        report = analyze_policy(payload)
        times.append((perf_counter() - start) * 1000)

    tracemalloc.start()
    try:
        analyze_policy(payload)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return {"bytes": len(payload), "findings": len(report.findings),
            "groups": len(report.finding_groups), "median_ms": round(median(times), 3),
            "max_ms": round(max(times), 3), "peak_python_bytes": peak}


def main():
    cases = {
        "small": (ROOT / "ec2-readonly-v5.json").read_bytes(),
        "medium": (ROOT / "aws-AmazonSageMakerFullAccess.json").read_bytes(),
        "large": (ROOT / "aws-ReadOnlyAccess.json").read_bytes(),
        "near_limit_repeated": json.dumps(
            {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}] * 5500},
            separators=(",", ":"),
        ).encode(),
    }
    print(json.dumps({name: measure(payload) for name, payload in cases.items()}, indent=2))


if __name__ == "__main__":
    main()
