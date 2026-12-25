"""
SentinelScope Flask Application Factory.
"""

from __future__ import annotations

import os
from flask import Flask
from app.database import init_db


def create_app(test_config: dict | None = None) -> Flask:
    """Application factory for SentinelScope."""
    app = Flask(__name__, instance_relative_config=True)

    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY", "sentinelscope-secret-dev-key-2026"),
        DATABASE=os.path.join(app.root_path, "..", "data", "sentinelscope.db"),
        MAX_CONTENT_LENGTH=16 * 1024 * 1024,  # 16 MB max log upload
    )

    if test_config:
        app.config.update(test_config)

    # Initialize the database schema
    init_db(app.config["DATABASE"])

    # Register routes blueprint
    from app.routes import bp
    app.register_blueprint(bp)

    return app
