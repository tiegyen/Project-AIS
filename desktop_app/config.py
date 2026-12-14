"""Desktop application configuration for Secure File Vault."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR: Path = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env", override=False)

_raw_ssl_cert = os.getenv("SSL_CERT_PATH") or "certs/cert.pem"
_cert_candidate = Path(_raw_ssl_cert)
if not _cert_candidate.is_absolute():
    _cert_candidate = (BASE_DIR / _cert_candidate).resolve()

API_BASE_URL: str = os.getenv("API_BASE_URL") or "http://127.0.0.1:5000"
WS_URL: str = os.getenv("WS_URL") or "ws://127.0.0.1:8765"
SSL_CERT_PATH: str = str(_cert_candidate)
VERIFY_SSL: bool = os.getenv("VERIFY_SSL", "false").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}
REQUEST_TIMEOUT: float = float(os.getenv("DESKTOP_REQUEST_TIMEOUT", "15"))


def get_requests_verify(verify_ssl: bool | None = None) -> bool | str:
    """Return requests `verify` argument using local SSL_CERT_PATH when enabled."""
    use_verify = VERIFY_SSL if verify_ssl is None else verify_ssl
    if not use_verify:
        return False
    cert_path = Path(SSL_CERT_PATH)
    if cert_path.is_file():
        return str(cert_path)
    return True


def is_https_url(url: str | None = None) -> bool:
    """Return True if the configured or given API URL uses HTTPS."""
    target = (url or API_BASE_URL).strip().lower()
    return target.startswith("https://")
