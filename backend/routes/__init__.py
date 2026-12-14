"""Flask route blueprints package."""

from __future__ import annotations

from backend.routes.admin_api_routes import admin_api_bp
from backend.routes.auth_routes import auth_bp
from backend.routes.cipher_routes import cipher_bp
from backend.routes.crypto_routes import crypto_bp
from backend.routes.file_routes import file_bp

__all__ = [
    "admin_api_bp",
    "auth_bp",
    "cipher_bp",
    "crypto_bp",
    "file_bp",
]
