# PolicyLens

PolicyLens is an AWS IAM policy risk analyzer for AI and ML workloads. This repository currently contains the project scaffold.

## Local setup

Use Python 3.12 and run these commands from the repository root in fish.

```fish
python3.12 -m venv .venv
source .venv/bin/activate.fish
python -m pip install -r requirements.txt
```

The deterministic analyzer will run without LLM credentials. See `.env.example` for optional provider settings.
