"""Flask application factory and HTTPS/HTTP runner for Secure File Vault."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from flask import Flask, request

from backend.config import Config
from backend.models.models import db, init_db
from backend.routes import (
    admin_api_bp,
    auth_bp,
    cipher_bp,
    crypto_bp,
    file_bp,
)
from backend.routes.helpers import api_err


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Create and configure the Flask application instance."""
    Config.reload(override=False)

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    upload_dir = Path(app.config.get("UPLOAD_FOLDER") or Config.UPLOAD_DIR)
    log_dir = Path(app.config.get("LOG_DIR") or Config.LOG_DIR)
    upload_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    (Config.BASE_DIR / "certs").mkdir(parents=True, exist_ok=True)
    app.config["UPLOAD_FOLDER"] = str(upload_dir)

    db.init_app(app)

    app.register_blueprint(auth_bp)
    app.register_blueprint(cipher_bp)
    app.register_blueprint(crypto_bp)
    app.register_blueprint(file_bp)
    app.register_blueprint(admin_api_bp)

    web_admin_file = (
        Path(__file__).resolve().parent / "routes" / "web_admin_routes.py"
    )
    if web_admin_file.is_file():
        from backend.routes.web_admin_routes import web_admin_bp

        app.register_blueprint(web_admin_bp)

    @app.errorhandler(404)
    def handle_404(exc: Exception) -> Any:
        if request.path.startswith("/api/"):
            return api_err("Resource or endpoint not found.", 404, "NOT_FOUND")
        return exc, 404

    @app.errorhandler(405)
    def handle_405(exc: Exception) -> Any:
        if request.path.startswith("/api/"):
            return api_err("HTTP method not allowed.", 405, "METHOD_NOT_ALLOWED")
        return exc, 405

    @app.errorhandler(413)
    def handle_413(exc: Exception) -> Any:
        if request.path.startswith("/api/"):
            return api_err(
                "Upload exceeds 50 MB MAX_CONTENT_LENGTH limit.",
                413,
                "PAYLOAD_TOO_LARGE",
            )
        return exc, 413

    if not app.config.get("SKIP_INIT_DB", False):
        init_db(app)

    return app


def main() -> None:
    """CLI entrypoint supporting HTTP and --https TLS mode."""
    Config.reload(override=False)
    parser = argparse.ArgumentParser(description="Run SecureFileVault Flask server.")
    parser.add_argument("--host", default=Config.FLASK_HOST)
    parser.add_argument("--port", type=int, default=Config.FLASK_PORT)
    parser.add_argument(
        "--https",
        action="store_true",
        help="Run Flask over HTTPS using certs/cert.pem and certs/key.pem.",
    )
    parser.add_argument(
        "--http",
        action="store_true",
        help="Force HTTP mode even when ENABLE_SSL=true in .env.",
    )
    args = parser.parse_args()

    ssl_context = None
    want_ssl = (args.https or bool(Config.ENABLE_SSL)) and not args.http
    if want_ssl:
        ssl_context = Config.get_ssl_context()
        if ssl_context is None:
            print(
                "[SSL] Missing SSL cert/key. Run 'python certs/generate_certs.py' "
                "to enable HTTPS. Falling back to HTTP."
            )

    app = create_app()
    scheme = "https" if ssl_context else "http"
    print(f"Starting SecureFileVault on {scheme}://{args.host}:{args.port}")
    app.run(
        host=args.host,
        port=args.port,
        debug=bool(app.config.get("DEBUG", False)),
        use_reloader=bool(app.config.get("FLASK_USE_RELOADER", False)),
        ssl_context=ssl_context,
    )


if __name__ == "__main__":
    main()
