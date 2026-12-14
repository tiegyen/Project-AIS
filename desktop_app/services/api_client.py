"""REST API client wrapper using requests.Session for Secure File Vault."""

from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Any

import requests

from desktop_app import config


class ApiError(Exception):
    """Structured API or network exception surfaced to the PyQt5 UI."""

    def __init__(
        self,
        message: str,
        status_code: int | None = None,
        error_code: str | None = None,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.details = details

    def __str__(self) -> str:
        prefix = f"[{self.error_code}] " if self.error_code else ""
        return f"{prefix}{self.message}"


class ApiClient:
    """Thread-safe REST client holding Bearer token and TLS verification config."""

    def __init__(
        self,
        base_url: str | None = None,
        ws_url: str | None = None,
        verify_ssl: bool | None = None,
        timeout: float | None = None,
    ) -> None:
        self.base_url: str = (base_url or config.API_BASE_URL).rstrip("/")
        self.ws_url: str = (ws_url or config.WS_URL).rstrip("/")
        self.verify_ssl: bool = (
            config.VERIFY_SSL if verify_ssl is None else bool(verify_ssl)
        )
        self.timeout: float = (
            config.REQUEST_TIMEOUT if timeout is None else float(timeout)
        )
        self.token: str | None = None
        self.current_user: dict[str, Any] | None = None
        self.session: requests.Session = requests.Session()
        self.session.headers.update({"Accept": "application/json"})

    def set_connection_options(
        self,
        base_url: str | None = None,
        ws_url: str | None = None,
        verify_ssl: bool | None = None,
    ) -> None:
        """Update endpoint URLs and TLS verification setting."""
        if base_url is not None:
            self.base_url = base_url.strip().rstrip("/")
        if ws_url is not None:
            self.ws_url = ws_url.strip().rstrip("/")
        if verify_ssl is not None:
            self.verify_ssl = bool(verify_ssl)

    @property
    def is_https(self) -> bool:
        """Return True when API base URL uses HTTPS."""
        return self.base_url.lower().startswith("https://")

    def set_token(self, token: str | None, user: dict[str, Any] | None = None) -> None:
        """Store or clear the active Base64 Bearer token and user profile."""
        self.token = token
        if user is not None:
            self.current_user = user
        if token:
            self.session.headers["Authorization"] = f"Bearer {token}"
        else:
            self.session.headers.pop("Authorization", None)
            if user is None:
                self.current_user = None

    def clear_session(self) -> None:
        """Clear token and user metadata locally."""
        self.set_token(None, None)

    def _build_url(self, path: str) -> str:
        clean_path = path if path.startswith("/") else f"/{path}"
        return f"{self.base_url}{clean_path}"

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        files: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        raw_response: bool = False,
    ) -> Any:
        url = self._build_url(path)
        verify = config.get_requests_verify(self.verify_ssl)
        try:
            response = self.session.request(
                method=method.upper(),
                url=url,
                json=json_body,
                params=params,
                files=files,
                data=data,
                timeout=self.timeout,
                verify=verify,
            )
        except requests.exceptions.SSLError as exc:
            raise ApiError(
                f"TLS/SSL certificate verification failed: {exc}",
                status_code=None,
                error_code="SSL_ERROR",
            ) from exc
        except requests.exceptions.Timeout as exc:
            raise ApiError(
                f"Request timed out after {self.timeout:.0f}s ({url}).",
                status_code=None,
                error_code="TIMEOUT",
            ) from exc
        except requests.exceptions.ConnectionError as exc:
            raise ApiError(
                f"Cannot connect to server at {self.base_url}. Is Flask running?",
                status_code=None,
                error_code="CONNECTION_ERROR",
            ) from exc
        except requests.RequestException as exc:
            raise ApiError(
                f"HTTP client error: {exc}",
                status_code=None,
                error_code="REQUEST_ERROR",
            ) from exc

        if raw_response and response.ok:
            content_type = (response.headers.get("Content-Type") or "").lower()
            if "application/json" not in content_type:
                return response

        payload: dict[str, Any] | None = None
        try:
            parsed = response.json()
            if isinstance(parsed, dict):
                payload = parsed
        except ValueError:
            payload = None

        if not response.ok or (payload is not None and payload.get("success") is False):
            message = (
                (payload or {}).get("message")
                or response.text.strip()
                or f"HTTP {response.status_code}"
            )
            error_code = (payload or {}).get("error_code")
            if response.status_code == 423 and not error_code:
                error_code = "ACCOUNT_LOCKED"
            raise ApiError(
                message=message,
                status_code=response.status_code,
                error_code=error_code,
                details=(payload or {}).get("data"),
            )

        if raw_response:
            return response
        if payload is not None and "data" in payload:
            return payload["data"]
        return payload if payload is not None else response.text

    # ------------------------------------------------------------------
    # Authentication (Cau 1)
    # ------------------------------------------------------------------
    def login(self, username: str, password: str) -> dict[str, Any]:
        """Authenticate user and persist returned Base64 Bearer token."""
        data = self._request(
            "POST",
            "/api/auth/login",
            json_body={"username": username, "password": password},
        )
        token = (data or {}).get("token")
        user = (data or {}).get("user")
        if token:
            self.set_token(token, user)
        return data or {}

    def register(
        self, username: str, email: str, password: str, role: str = "user"
    ) -> dict[str, Any]:
        """Register a new user account."""
        return (
            self._request(
                "POST",
                "/api/auth/register",
                json_body={
                    "username": username,
                    "email": email,
                    "password": password,
                    "role": role,
                },
            )
            or {}
        )

    def logout(self) -> None:
        """Revoke active session token on backend and clear local state."""
        try:
            if self.token:
                self._request("POST", "/api/auth/logout")
        finally:
            self.clear_session()

    def me(self) -> dict[str, Any]:
        """Fetch current authenticated user profile."""
        data = self._request("GET", "/api/auth/me") or {}
        if isinstance(data, dict):
            user = data.get("user") if "user" in data else data
            if isinstance(user, dict):
                self.current_user = user
        return data

    # ------------------------------------------------------------------
    # Classical Ciphers & Analysis (Cau 1)
    # ------------------------------------------------------------------
    def cipher_encrypt(self, algorithm: str, text: str, key: Any) -> dict[str, Any]:
        """Encrypt text using one of the 5 classical ciphers."""
        return (
            self._request(
                "POST",
                "/api/ciphers/encrypt",
                json_body={"algorithm": algorithm, "text": text, "key": key},
            )
            or {}
        )

    def cipher_decrypt(self, algorithm: str, text: str, key: Any) -> dict[str, Any]:
        """Decrypt text using one of the 5 classical ciphers."""
        return (
            self._request(
                "POST",
                "/api/ciphers/decrypt",
                json_body={"algorithm": algorithm, "text": text, "key": key},
            )
            or {}
        )

    def caesar_crack(self, ciphertext: str) -> dict[str, Any]:
        """Run 25-shift Caesar brute-force analysis."""
        return (
            self._request(
                "POST",
                "/api/ciphers/caesar-crack",
                json_body={"text": ciphertext, "ciphertext": ciphertext},
            )
            or {}
        )

    def cipher_frequency(self, text: str) -> dict[str, Any]:
        """Compute A-Z letter frequency counts and percentages."""
        return (
            self._request(
                "POST",
                "/api/ciphers/frequency",
                json_body={"text": text},
            )
            or {}
        )

    # ------------------------------------------------------------------
    # Asymmetric Keys, Signatures, Hybrid Crypto & Benchmark (Cau 2)
    # ------------------------------------------------------------------
    def list_keys(self) -> list[dict[str, Any]]:
        """List RSA/ECC key records for the current user."""
        data = self._request("GET", "/api/crypto/keys")
        if isinstance(data, dict) and "keys" in data:
            return list(data["keys"])
        return list(data or [])

    def generate_key(
        self, algorithm: str = "RSA", key_size_or_curve: str | int = 2048
    ) -> dict[str, Any]:
        """Generate an RSA or ECC keypair on the backend."""
        body: dict[str, Any] = {
            "algorithm": algorithm,
            "key_size_or_curve": str(key_size_or_curve),
        }
        if str(algorithm).upper() == "RSA":
            try:
                body["bits"] = int(key_size_or_curve)
            except (TypeError, ValueError):
                body["bits"] = 2048
        else:
            body["curve"] = str(key_size_or_curve)
        return self._request("POST", "/api/crypto/keys", json_body=body) or {}

    def export_key(
        self,
        key_id: int | str,
        passphrase: str,
        *,
        private_key_pem: str | None = None,
    ) -> dict[str, Any]:
        """Export a passphrase-protected private key JSON payload."""
        body: dict[str, Any] = {"key_id": key_id, "passphrase": passphrase}
        if private_key_pem:
            body["private_key_pem"] = private_key_pem
        return self._request("POST", "/api/crypto/keys/export", json_body=body) or {}

    def import_key(
        self,
        exported_payload: dict[str, Any] | str,
        passphrase: str,
        *,
        register_public: bool = True,
    ) -> dict[str, Any]:
        """Import a passphrase-protected private key JSON payload."""
        return (
            self._request(
                "POST",
                "/api/crypto/keys/import",
                json_body={
                    "encrypted_bundle": exported_payload,
                    "key_data": exported_payload,
                    "passphrase": passphrase,
                    "register_public": register_public,
                },
            )
            or {}
        )

    def revoke_key(self, key_id: int | str) -> dict[str, Any]:
        """Revoke an existing key record."""
        return self._request("POST", f"/api/crypto/keys/{key_id}/revoke") or {}

    def sign_data(
        self,
        data_text: str,
        *,
        algorithm: str = "RSA",
        key_id: int | None = None,
        private_key: Any = None,
    ) -> dict[str, Any]:
        """Sign data or digest using RSA or ECDSA."""
        body: dict[str, Any] = {
            "data": data_text,
            "algorithm": algorithm,
        }
        if key_id is not None:
            body["key_id"] = key_id
        if private_key is not None:
            body["private_key"] = private_key
        return self._request("POST", "/api/crypto/sign", json_body=body) or {}

    def verify_data(
        self,
        data_text: str,
        signature_b64: str,
        *,
        algorithm: str = "RSA",
        key_id: int | None = None,
        public_key: Any = None,
    ) -> dict[str, Any]:
        """Verify digital signature against data/digest."""
        body: dict[str, Any] = {
            "data": data_text,
            "signature_b64": signature_b64,
            "algorithm": algorithm,
        }
        if key_id is not None:
            body["key_id"] = key_id
        if public_key is not None:
            body["public_key"] = public_key
        return self._request("POST", "/api/crypto/verify", json_body=body) or {}

    def hybrid_encrypt(
        self,
        plaintext_b64: str,
        *,
        scheme: str = "RSA",
        recipient_public_key: str | None = None,
        recipient_username: str | None = None,
    ) -> dict[str, Any]:
        """Encrypt payload using AES + RSA/ECC key wrapping."""
        body: dict[str, Any] = {
            "plaintext_b64": plaintext_b64,
            "scheme": scheme,
        }
        if recipient_public_key:
            body["recipient_public_key"] = recipient_public_key
        if recipient_username:
            body["recipient_username"] = recipient_username
        return (
            self._request("POST", "/api/crypto/hybrid/encrypt", json_body=body) or {}
        )

    def hybrid_decrypt(
        self,
        envelope: dict[str, Any],
        *,
        key_id: int | None = None,
        private_key: Any = None,
    ) -> dict[str, Any]:
        """Decrypt a hybrid AES + RSA/ECC encrypted envelope."""
        body: dict[str, Any] = dict(envelope)
        if key_id is not None:
            body["key_id"] = key_id
        if private_key is not None:
            body["private_key"] = private_key
        return (
            self._request("POST", "/api/crypto/hybrid/decrypt", json_body=body) or {}
        )

    def benchmark(self, iterations: int = 3) -> list[dict[str, Any]]:
        """Run RSA vs ECC performance benchmark."""
        data = self._request(
            "GET", "/api/crypto/benchmark", params={"iterations": iterations}
        )
        if isinstance(data, dict) and "results" in data:
            return list(data["results"])
        if isinstance(data, dict) and "rows" in data:
            return list(data["rows"])
        return list(data or [])

    # ------------------------------------------------------------------
    # Files & Zero-Knowledge Sharing (Cau 1 & Cau 3)
    # ------------------------------------------------------------------
    def list_files(self) -> list[dict[str, Any]]:
        """List vault files accessible by current user."""
        data = self._request("GET", "/api/files")
        if isinstance(data, dict) and "files" in data:
            return list(data["files"])
        return list(data or [])

    def upload_file(
        self,
        file_path: str,
        *,
        metadata_b64: str | None = None,
        sha256_hash: str | None = None,
        signature_b64: str | None = None,
        nonce_info: str | None = None,
        owner_wrapped_key_b64: str | None = None,
    ) -> dict[str, Any]:
        """Upload file via REST multipart form (Cau 1 baseline)."""
        path_obj = Path(file_path)
        form_data: dict[str, str] = {}
        if metadata_b64 is not None:
            form_data["metadata_b64"] = metadata_b64
        if sha256_hash is not None:
            form_data["sha256_hash"] = sha256_hash
        if signature_b64 is not None:
            form_data["signature_b64"] = signature_b64
        if nonce_info is not None:
            form_data["nonce_info"] = nonce_info
        if owner_wrapped_key_b64 is not None:
            form_data["owner_wrapped_key_b64"] = owner_wrapped_key_b64

        with path_obj.open("rb") as handle:
            files = {"file": (path_obj.name, handle, "application/octet-stream")}
            return (
                self._request(
                    "POST", "/api/files/upload", files=files, data=form_data
                )
                or {}
            )

    def upload_ciphertext_json(
        self,
        *,
        original_filename: str,
        ciphertext_b64: str,
        sha256_hash: str = "",
        metadata_b64: str = "",
        nonce_info: str = "",
        owner_wrapped_key_b64: str = "",
        signature_b64: str = "",
        verify_status: str = "",
    ) -> dict[str, Any]:
        """Register Zero-Knowledge ciphertext blob & metadata via JSON upload."""
        return (
            self._request(
                "POST",
                "/api/files/upload",
                json_body={
                    "original_filename": original_filename,
                    "ciphertext_b64": ciphertext_b64,
                    "sha256_hash": sha256_hash,
                    "metadata_b64": metadata_b64,
                    "nonce_info": nonce_info,
                    "owner_wrapped_key_b64": owner_wrapped_key_b64,
                    "signature_b64": signature_b64,
                    "verify_status": verify_status,
                },
            )
            or {}
        )

    def download_file(
        self,
        file_id: int | str,
        output_path: str | None = None,
        *,
        as_json: bool = False,
    ) -> bytes | dict[str, Any]:
        """Download file bytes (default) or JSON metadata envelope (?format=json)."""
        params = {"format": "json"} if as_json else None
        if as_json:
            return (
                self._request("GET", f"/api/files/{file_id}/download", params=params)
                or {}
            )

        response = self._request(
            "GET", f"/api/files/{file_id}/download", raw_response=True
        )
        if isinstance(response, dict):
            content_b64 = response.get("content_b64") or ""
            raw_bytes = base64.b64decode(content_b64) if content_b64 else b""
        else:
            raw_bytes = response.content

        if output_path:
            Path(output_path).write_bytes(raw_bytes)
        return raw_bytes

    def share_file(
        self,
        file_id: int | str,
        recipient_username: str,
        recipient_wrapped_key_b64: str,
    ) -> dict[str, Any]:
        """Share file access with recipient using re-wrapped key."""
        return (
            self._request(
                "POST",
                f"/api/files/{file_id}/share",
                json_body={
                    "recipient_username": recipient_username,
                    "recipient_wrapped_key_b64": recipient_wrapped_key_b64,
                },
            )
            or {}
        )

    def revoke_share(
        self, file_id: int | str, recipient_username: str
    ) -> dict[str, Any]:
        """Revoke shared access for a recipient."""
        return (
            self._request(
                "POST",
                f"/api/files/{file_id}/revoke",
                json_body={"recipient_username": recipient_username},
            )
            or {}
        )

    def verify_file(self, file_id: int | str) -> dict[str, Any]:
        """Verify stored file SHA-256 and digital signature."""
        return self._request("GET", f"/api/files/{file_id}/verify") or {}

    def get_user_public_key(self, username: str) -> dict[str, Any]:
        """Lookup active public key PEM and fingerprint for a user."""
        return self._request("GET", f"/api/users/{username}/public-key") or {}

    # ------------------------------------------------------------------
    # Steganography & Base64 (Cau 4)
    # ------------------------------------------------------------------
    def stego_encode(
        self,
        cover_png_b64: str,
        secret_payload: str | dict[str, Any],
        *,
        mode: str = "backup_key",
        use_base64: bool = True,
    ) -> dict[str, Any]:
        """Embed backup key or watermark into a PNG image via LSB steganography."""
        return (
            self._request(
                "POST",
                "/api/stego/encode",
                json_body={
                    "image_b64": cover_png_b64,
                    "payload": secret_payload,
                    "mode": mode,
                    "use_base64": use_base64,
                },
            )
            or {}
        )

    def stego_decode(
        self, stego_png_b64: str, *, use_base64: bool = True
    ) -> dict[str, Any]:
        """Extract hidden payload from a stego PNG image."""
        return (
            self._request(
                "POST",
                "/api/stego/decode",
                json_body={"image_b64": stego_png_b64, "use_base64": use_base64},
            )
            or {}
        )
