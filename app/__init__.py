"""Create the PolicyLens Flask application."""

from os import environ
from pathlib import Path
from tempfile import gettempdir

from dotenv import load_dotenv
from flask import Flask

from .analyzer.engine import MAX_POLICY_BYTES
from .demo import load_demo_policies
from .llm.explain import Explainer
from .routes import policies


def create_app() -> Flask:
    """Configure request limits and register the analysis routes."""
    load_dotenv()
    app = Flask(__name__)
    # Allow room for multipart headers while keeping uploads under the disk-spool limit.
    app.config.from_mapping(
        MAX_POLICY_BYTES=MAX_POLICY_BYTES,
        MAX_CONTENT_LENGTH=MAX_POLICY_BYTES + 16 * 1024,
        MAX_FORM_MEMORY_SIZE=MAX_POLICY_BYTES + 16 * 1024,
        MAX_FORM_PARTS=8,
        LLM_EXPLAINER=Explainer.from_env(),
        LLM_RATE_LIMIT_DB=environ.get("LLM_RATE_LIMIT_DB", str(Path(gettempdir()) / "policylens-llm.sqlite3")),
        LLM_REQUESTS_PER_MINUTE=int(environ.get("LLM_REQUESTS_PER_MINUTE", "12")),
        DEMO_POLICIES=load_demo_policies(),
    )
    app.register_blueprint(policies)
    return app
