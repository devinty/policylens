"""Fetch and evaluate the current AWS versions of 18 managed policies."""

from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
import json
from urllib.request import urlopen

from app.analyzer.engine import PolicyValidationError, analyze_policy

names = """
AdministratorAccess ReadOnlyAccess PowerUserAccess AmazonEC2FullAccess AmazonEC2ReadOnlyAccess
AmazonRDSFullAccess AmazonRDSReadOnlyAccess AmazonS3FullAccess AmazonS3ReadOnlyAccess AWSKeyManagementServicePowerUser
AWSCloudTrail_FullAccess AWSCloudTrail_ReadOnlyAccess AmazonGuardDutyFullAccess AmazonGuardDutyReadOnlyAccess
AWSConfigUserAccess AmazonBedrockFullAccess AmazonSageMakerFullAccess AWSLambda_FullAccess
""".split()

class Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.depth = 0
        self.blocks = []
    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            self.depth += 1
            self.blocks.append("")
    def handle_endtag(self, tag):
        if tag == "pre":
            self.depth -= 1
    def handle_data(self, data):
        if self.depth:
            self.blocks[-1] += data

def fetch(name):
    url = f"https://docs.aws.amazon.com/aws-managed-policy/latest/reference/{name}.html"
    with urlopen(url, timeout=20) as response:
        page = response.read().decode()
    parser = Parser()
    parser.feed(page)
    for block in parser.blocks:
        try:
            policy = json.loads(block)
        except ValueError:
            continue
        if isinstance(policy, dict) and "Statement" in policy:
            raw = json.dumps(policy, separators=(",", ":"), ensure_ascii=False)
            return name, {"source": url, "policy": raw}
    raise ValueError(f"No policy on {url}")

def main():
    with ThreadPoolExecutor(max_workers=6) as pool:
        records = dict(pool.map(fetch, names))
    print("| Policy | Score | Findings | Matched rules |")
    print("| --- | ---: | ---: | --- |")
    for name, record in records.items():
        link = f"[{name}]({record['source']})"
        try:
            report = analyze_policy(record["policy"])
        except PolicyValidationError as error:
            print(f"| {link} | — | — | {error} |")
            continue
        rules = ", ".join(sorted({finding.id for finding in report.findings}))
        print(f"| {link} | {report.risk_score} | {len(report.findings)} | {rules or 'None'} |")


if __name__ == "__main__":
    main()
