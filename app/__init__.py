"""Create the PolicyLens Flask application."""

from dotenv import load_dotenv
from flask import Flask

from .analyzer.engine import MAX_POLICY_BYTES
from .llm.explain import Explainer
from .routes import policies


def create_app() -> Flask:
    """Configure request limits and register the analysis routes."""
    load_dotenv()
    app = Flask(__name__)
    # Allow room for multipart headers while keeping uploads under the disk-spool limit.
    app.config.from_mapping(
        MAX_CONTENT_LENGTH=MAX_POLICY_BYTES + 16 * 1024,
        MAX_FORM_MEMORY_SIZE=MAX_POLICY_BYTES + 16 * 1024,
        MAX_FORM_PARTS=8,
        LLM_EXPLAINER=Explainer.from_env(),
    )
    app.register_blueprint(policies)
    return app
