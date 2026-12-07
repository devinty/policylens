"""Curated synthetic policies for the demo picker."""

from pathlib import Path

DEMO_DIRECTORY = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "demo"
DEMO_CATALOG = (
    (
        "bedrock-service-admin", "Bedrock service-wide permissions",
        "An inference role grants every Bedrock action across all resources.",
    ),
    (
        "s3-wildcard-actions", "Wildcard S3 reads",
        "A data loader uses s3:Get* instead of listing the read operations it needs.",
    ),
    (
        "sagemaker-pass-any-role", "Pass any SageMaker role",
        "A training launcher can pass any IAM role to SageMaker.",
    ),
    (
        "policy-version-editor", "Workload can edit policy versions",
        "A training role can create IAM policy versions instead of only consuming AWS services.",
    ),
    (
        "iam-user-policy-attachment", "Workload can attach user policies",
        "A model operations role can attach managed policies to a demo IAM user.",
    ),
    (
        "training-data-read-all", "Read training data from any bucket",
        "A dataset loader can read objects across all S3 buckets instead of its training prefix.",
    ),
    (
        "artifact-delete-all", "Delete artifacts from any bucket",
        "A model artifact cleanup role can delete objects across all buckets.",
    ),
    (
        "secrets-reader-all", "Read any secret",
        "A training job can read any Secrets Manager secret instead of its dataset credential.",
    ),
    (
        "kms-decrypt-all", "Decrypt with any regional key",
        "An artifact reader can use every KMS key in the account and region to decrypt data.",
    ),
    (
        "model-invoke-no-boundary", "Model invocation without a request guard",
        "An inference role names one model but omits MFA and approved source network checks.",
    ),
    (
        "training-job-no-boundary", "Job creation without a request guard",
        "A training policy checks the region but omits MFA and approved source network checks.",
    ),
    (
        "bedrock-any-foundation-model", "Invoke any foundation model",
        "A model gateway can invoke all foundation models in its Bedrock region.",
    ),
    (
        "bedrock-stream-any-profile", "Stream from any inference profile",
        "A streaming endpoint can use any Bedrock inference profile in the account and region.",
    ),
    (
        "sagemaker-create-any-job", "Create training jobs on any resource",
        "An ML pipeline grants training job creation across all resources.",
    ),
    (
        "sagemaker-create-all-job-names", "Create training jobs across projects",
        "A shared launcher can create any training job in the account and region without a project name boundary.",
    ),
)


def load_demo_policies() -> dict[str, dict[str, str]]:
    """Read the bundled demo policy text and its display metadata."""
    return {
        slug: {
            "title": title,
            "description": description,
            "policy": (DEMO_DIRECTORY / f"{slug}.json").read_text(encoding="utf-8"),
        }
        for slug, title, description in DEMO_CATALOG
    }
