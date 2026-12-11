"""Analyze a policy locally and optionally enforce a CI severity threshold."""

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import quote

from .engine import analyze_policy, configured_policy_limit
from .output import json_report, sarif_report
from .review import analyze_trust


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("--type", choices=("identity", "trust"), default="identity")
    parser.add_argument("--account", help="Owning AWS account ID for trust policy checks")
    parser.add_argument("--format", choices=("json", "sarif"), default="json")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--fail-on-high", action="store_true")
    args = parser.parse_args()
    try:
        limit = configured_policy_limit()
        with args.policy.open("rb") as source:
            data = source.read(limit + 1)
        report = (analyze_trust(data, args.account, max_bytes=limit) if args.type == "trust"
                  else analyze_policy(data, max_bytes=limit))
        if args.format == "sarif":
            artifact = args.policy.resolve().relative_to(Path.cwd()) if (
                args.policy.resolve().is_relative_to(Path.cwd())
            ) else Path(args.policy.name)
            result = sarif_report(report, quote(artifact.as_posix()))
        else:
            result = json_report(report)
        output = json.dumps(result, indent=2) + "\n"
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        else:
            print(output, end="")
    except (OSError, ValueError) as error:
        print(f"PolicyLens: {error}", file=sys.stderr)
        return 2
    if args.fail_on_high and (report.severity_summary["High"] or report.severity_summary["Critical"]):
        print("PolicyLens found High or Critical findings.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
