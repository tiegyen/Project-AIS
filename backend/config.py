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


class Config:
    """Application settings populated from environment variables and .env."""

    BASE_DIR: Path = BASE_DIR
    FLASK_ENV: str
    DEBUG: bool
    FLASK_HOST: str
    FLASK_PORT: int
    FLASK_SECRET_KEY: str
    SECRET_KEY: str
    DATABASE_URL: str
    SSL_CERT_PATH: str
    SSL_KEY_PATH: str
    WS_HOST: str
    WS_PORT: int
    UPLOAD_DIR: Path
    LOG_DIR: Path
    TELEGRAM_BOT_TOKEN: str
    TELEGRAM_CHAT_ID: str

    @classmethod
    def reload(cls, override: bool = True) -> None:
        """Load .env from BASE_DIR and refresh configuration attributes."""
        load_dotenv(BASE_DIR / ".env", override=override)

        cls.BASE_DIR = BASE_DIR
        cls.FLASK_ENV = os.getenv("FLASK_ENV") or "development"
        cls.DEBUG = _parse_bool(os.getenv("FLASK_DEBUG"), default=False)
        cls.FLASK_HOST = os.getenv("FLASK_HOST") or "127.0.0.1"
        cls.FLASK_PORT = int(os.getenv("FLASK_PORT") or "5000")
        cls.FLASK_SECRET_KEY = (
            os.getenv("FLASK_SECRET_KEY") or "dev-only-change-in-env"
        )
        cls.SECRET_KEY = cls.FLASK_SECRET_KEY
        cls.DATABASE_URL = (
            os.getenv("DATABASE_URL")
            or f"sqlite:///{(BASE_DIR / 'vault.db').as_posix()}"
        )
        cls.SSL_CERT_PATH = os.getenv("SSL_CERT_PATH") or "certs/cert.pem"
        cls.SSL_KEY_PATH = os.getenv("SSL_KEY_PATH") or "certs/key.pem"
        cls.WS_HOST = os.getenv("WS_HOST") or "127.0.0.1"
        cls.WS_PORT = int(os.getenv("WS_PORT") or "8765")
        cls.UPLOAD_DIR = _resolve_path(os.getenv("UPLOAD_DIR") or "uploads")
        cls.LOG_DIR = _resolve_path(os.getenv("LOG_DIR") or "logs")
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
