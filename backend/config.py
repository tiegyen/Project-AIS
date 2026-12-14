"""Centralized application configuration loaded from .env via python-dotenv."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR: Path = Path(__file__).resolve().parent.parent


def _parse_bool(value: str | None, default: bool = False) -> bool:
    """Parse common truthy/falsy environment string values into a boolean."""
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    return default


def _resolve_path(raw_path: str) -> Path:
    """Resolve a path relative to BASE_DIR unless it is already absolute."""
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return candidate
    return (BASE_DIR / candidate).resolve()


def _normalize_db_uri(raw_uri: str | None) -> str:
    """Normalize SQLite relative URIs against BASE_DIR so DB path stays consistent."""
    if not raw_uri:
        return f"sqlite:///{(BASE_DIR / 'vault.db').as_posix()}"
    if raw_uri.startswith("sqlite:///"):
        target = raw_uri[len("sqlite:///"):]
        is_abs = target.startswith("/") or (len(target) >= 2 and target[1] == ":")
        if target != ":memory:" and not is_abs:
            return f"sqlite:///{(BASE_DIR / target).as_posix()}"
    return raw_uri


class Config:
    """Application settings populated from environment variables and .env."""

    BASE_DIR: Path = BASE_DIR
    FLASK_ENV: str
    DEBUG: bool
    FLASK_USE_RELOADER: bool
    FLASK_HOST: str
    FLASK_PORT: int
    FLASK_SECRET_KEY: str
    SECRET_KEY: str
    DATABASE_URL: str
    SQLALCHEMY_DATABASE_URI: str
    SQLALCHEMY_TRACK_MODIFICATIONS: bool = False
    ENABLE_SSL: bool
    SSL_CERT_PATH: str
    SSL_KEY_PATH: str
    WS_HOST: str
    WS_PORT: int
    UPLOAD_DIR: Path
    UPLOAD_FOLDER: str
    LOG_DIR: Path
    MAX_CONTENT_LENGTH: int = 50 * 1024 * 1024
    ENABLE_ACCOUNT_LOCKOUT: bool
    MAX_FAILED_LOGINS: int
    LOCKOUT_MINUTES: int
    TELEGRAM_BOT_TOKEN: str
    TELEGRAM_CHAT_ID: str

    @classmethod
    def reload(cls, override: bool = True) -> None:
        """Load .env from BASE_DIR and refresh configuration attributes."""
        load_dotenv(BASE_DIR / ".env", override=override)

        cls.BASE_DIR = BASE_DIR
        cls.FLASK_ENV = os.getenv("FLASK_ENV") or "development"
        cls.DEBUG = _parse_bool(os.getenv("FLASK_DEBUG"), default=False)
        cls.FLASK_USE_RELOADER = _parse_bool(
            os.getenv("FLASK_USE_RELOADER"), default=False
        )
        cls.FLASK_HOST = os.getenv("FLASK_HOST") or "127.0.0.1"
        cls.FLASK_PORT = int(os.getenv("FLASK_PORT") or "5000")
        cls.FLASK_SECRET_KEY = (
            os.getenv("FLASK_SECRET_KEY") or "dev-only-change-in-env"
        )
        cls.SECRET_KEY = cls.FLASK_SECRET_KEY
        cls.DATABASE_URL = _normalize_db_uri(os.getenv("DATABASE_URL"))
        cls.SQLALCHEMY_DATABASE_URI = cls.DATABASE_URL
        cls.SQLALCHEMY_TRACK_MODIFICATIONS = False
        cls.ENABLE_SSL = _parse_bool(os.getenv("ENABLE_SSL"), default=True)
        cls.SSL_CERT_PATH = os.getenv("SSL_CERT_PATH") or "certs/cert.pem"
        cls.SSL_KEY_PATH = os.getenv("SSL_KEY_PATH") or "certs/key.pem"
        cls.WS_HOST = os.getenv("WS_HOST") or "127.0.0.1"
        cls.WS_PORT = int(os.getenv("WS_PORT") or "8765")
        cls.UPLOAD_DIR = _resolve_path(os.getenv("UPLOAD_DIR") or "uploads")
        cls.UPLOAD_FOLDER = str(cls.UPLOAD_DIR)
        cls.LOG_DIR = _resolve_path(os.getenv("LOG_DIR") or "logs")
        cls.MAX_CONTENT_LENGTH = int(
            os.getenv("MAX_CONTENT_LENGTH") or str(50 * 1024 * 1024)
        )
        cls.ENABLE_ACCOUNT_LOCKOUT = _parse_bool(
            os.getenv("ENABLE_ACCOUNT_LOCKOUT"), default=True
        )
        cls.MAX_FAILED_LOGINS = max(1, int(os.getenv("MAX_FAILED_LOGINS") or "5"))
        cls.LOCKOUT_MINUTES = max(1, int(os.getenv("LOCKOUT_MINUTES") or "5"))
        cls.TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
        cls.TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

    @classmethod
    def ensure_runtime_dirs(cls) -> None:
        """Create required runtime directories (uploads, logs, certs) if missing."""
        cls.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        cls.LOG_DIR.mkdir(parents=True, exist_ok=True)
        (cls.BASE_DIR / "certs").mkdir(parents=True, exist_ok=True)

    @classmethod
    def get_ssl_context(cls) -> tuple[str, str] | None:
        """Return (cert_path, key_path) if both SSL files exist, else None."""
        if not cls.SSL_CERT_PATH or not cls.SSL_KEY_PATH:
            return None
        cert_file = _resolve_path(cls.SSL_CERT_PATH)
        key_file = _resolve_path(cls.SSL_KEY_PATH)
        if cert_file.is_file() and key_file.is_file():
            return str(cert_file), str(key_file)
        return None


Config.reload(override=False)
