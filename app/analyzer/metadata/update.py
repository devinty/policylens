"""Refresh the checked-in AWS Service Authorization Reference snapshot."""

import gzip
import json
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

SERVICES = ("iam", "sts", "bedrock", "sagemaker", "s3", "kms", "secretsmanager",
            "lambda", "ec2", "rds", "cloudtrail", "guardduty", "config")
BASE = "https://servicereference.us-east-1.amazonaws.com"


def fetch(service):
    url = f"{BASE}/v1/{service}/{service}.json"
    with urlopen(url, timeout=20) as response:
        raw = response.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError(f"AWS metadata for {service} exceeds the download limit.")
    parsed = json.loads(raw)
    if parsed["Name"] != service or not parsed["Actions"]:
        raise ValueError(f"Unexpected AWS service reference for {service}.")
    return service, {
        "source": url, "sha256": sha256(raw).hexdigest(), "version": parsed["Version"],
        "actions": {
            action["Name"].lower(): {
                "resources": action.get("Resources", []),
                "condition_keys": action.get("ActionConditionKeys"),
                "properties": action.get("Annotations", {}).get("Properties", {}),
                "dependent_actions": action.get("DependentActions"),
            }
            for action in parsed["Actions"]
        },
        "resources": {item["Name"]: item["ARNFormats"] for item in parsed.get("Resources", [])},
        "condition_keys": parsed.get("ConditionKeys", []),
    }


def main():
    with ThreadPoolExecutor(max_workers=4) as executor:
        services = dict(executor.map(fetch, SERVICES))
    output = json.dumps({"schema": 1, "services": services}, sort_keys=True, separators=(",", ":"))
    path = Path(__file__).with_name("snapshot.json.gz")
    path.write_bytes(gzip.compress(output.encode(), mtime=0))
    print(f"Stored {sum(len(service['actions']) for service in services.values())} actions from {len(services)} services.")


if __name__ == "__main__":
    main()
