"""Pytest configuration and isolated fixtures for Secure File Vault."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable

import pytest
from flask import Flask
from flask.testing import FlaskClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app import create_app
from backend.models.models import db


@pytest.fixture()
def app_factory(tmp_path: Path) -> Callable[[dict[str, Any] | None], Flask]:
    """Create isolated Flask apps backed by tmp_path SQLite DB and uploads dir."""
    created_apps: list[Flask] = []

    def _create(overrides: dict[str, Any] | None = None) -> Flask:
        idx = len(created_apps)
        upload_dir = tmp_path / f"uploads_{idx}"
        log_dir = tmp_path / f"logs_{idx}"
        db_file = tmp_path / f"test_vault_{idx}.db"

        config: dict[str, Any] = {
            "TESTING": True,
            "SECRET_KEY": "pytest-secret-key",
            "FLASK_SECRET_KEY": "pytest-secret-key",
            "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_file.as_posix()}",
            "SQLALCHEMY_TRACK_MODIFICATIONS": False,
            "UPLOAD_FOLDER": str(upload_dir),
            "UPLOAD_DIR": upload_dir,
            "LOG_DIR": log_dir,
            "ENABLE_ACCOUNT_LOCKOUT": True,
            "MAX_FAILED_LOGINS": 5,
            "LOCKOUT_MINUTES": 5,
        }
        if overrides:
            config.update(overrides)

        flask_app = create_app(test_config=config)
        created_apps.append(flask_app)
        return flask_app

    yield _create

    for flask_app in created_apps:
        with flask_app.app_context():
            db.session.remove()
            db.engine.dispose()


@pytest.fixture()
def app(app_factory: Callable[[dict[str, Any] | None], Flask]) -> Flask:
    """Provide a default isolated Flask application with seeded test data."""
    return app_factory(None)


@pytest.fixture()
def client(app: Flask) -> FlaskClient:
    """Provide a Flask test client bound to the isolated application."""
    return app.test_client()


@pytest.fixture()
def auth_headers(client: FlaskClient) -> Callable[[str, str], dict[str, str]]:
    """Return a helper that logs in via /api/auth/login and builds Bearer headers."""

    def _login_headers(
        username: str = "user1", password: str = "User@123"
    ) -> dict[str, str]:
        resp = client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
        )
        assert resp.status_code == 200, f"Login failed for {username}: {resp.get_json()}"
        payload = resp.get_json()
        token = payload["data"]["token"]
        return {"Authorization": f"Bearer {token}"}

    return _login_headers
