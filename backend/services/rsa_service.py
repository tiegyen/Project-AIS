"""Mock RSA service stub for key management, export/import, and signing (Cau 2).

Owner: Thanh vien 1 (Cau 2 - Thu / Nhi).
Status: MOCK / STUB. Teammate must replace with custom Miller-Rabin + RSA math.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from pathlib import Path
from typing import Any


class RSAService:
    """Mock RSA service preserving exact API contract for Desktop and Web UI."""

    def is_probable_prime(self, n: int, rounds: int = 40) -> bool:
        """Mock primality stub; replace with real k-round Miller-Rabin."""
        # TODO: [Cau 2 - Thanh vien 1] tu cai dat thuat toan that tai day
        _ = rounds
        return n == 2 or (n > 2 and n % 2 == 1)

    def get_key_fingerprint(self, public_key: Any) -> str:
        """Return mock SHA-256 AA:BB:... fingerprint for public_key."""
        # TODO: [Cau 2 - Thanh vien 1] tu cai dat thuat toan that tai day
        text = (
            public_key.decode("utf-8", errors="ignore")
            if isinstance(public_key, bytes)
            else str(public_key)
        )
        digest = hashlib.sha256(text.strip().encode("utf-8")).hexdigest().upper()
        return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))

    def generate_keypair(self, bits: int = 2048) -> dict[str, Any]:
        """Generate mock RSA keypair strings and fingerprint."""
        # TODO: [Cau 2 - Thanh vien 1] tu cai dat thuat toan that tai day
        if int(bits) < 1024:
            raise ValueError("RSA key size must be at least 1024 bits.")
        tag = secrets.token_hex(8).upper()
        pub_pem = (
            f"-----BEGIN MOCK RSA PUBLIC KEY-----\n"
            f"MOCK-RSA-{bits}-PUB-{tag}\n"
            f"-----END MOCK RSA PUBLIC KEY-----"
        )
        priv_pem = (
            f"-----BEGIN MOCK RSA PRIVATE KEY-----\n"
            f"MOCK-RSA-{bits}-PRIV-{tag}\n"
            f"-----END MOCK RSA PRIVATE KEY-----"
        )
        return {
            "algorithm": "RSA",
            "bits": int(bits),
            "public_key": (65537, 0),
            "private_key": (0, 0),
            "public_key_pem": pub_pem,
            "private_key_pem": priv_pem,
            "fingerprint": self.get_key_fingerprint(pub_pem),
            "is_mock": True,
        }

    def encrypt(self, data: bytes, public_key: Any) -> bytes:
        """Return mock RSA ciphertext bytes."""
        # TODO: [Cau 2 - Thanh vien 1] tu cai dat thuat toan that tai day
        _ = public_key
        return b"[MOCK-RSA-ENC]" + data

    def decrypt(self, ciphertext: bytes, private_key: Any) -> bytes:
        """Return mock RSA decrypted bytes."""
        # TODO: [Cau 2 - Thanh vien 1] tu cai dat thuat toan that tai day
        _ = private_key
        prefix = b"[MOCK-RSA-ENC]"
        return ciphertext[len(prefix) :] if ciphertext.startswith(prefix) else ciphertext

    def sign_bytes(self, data: bytes, private_key: Any) -> bytes:
        """Return mock RSA signature bound to SHA-256 prefix of data."""
        # TODO: [Cau 2 - Thanh vien 1] tu cai dat thuat toan that tai day
        _ = private_key
        digest_tag = hashlib.sha256(data).hexdigest()[:12].encode("ascii")
        return b"[MOCK-RSA-SIG]" + digest_tag

    def verify_bytes(self, data: bytes, signature: bytes, public_key: Any) -> bool:
        """Verify mock RSA signature tag against data SHA-256 prefix."""
        # TODO: [Cau 2 - Thanh vien 1] tu cai dat thuat toan that tai day
        _ = public_key
        expected = b"[MOCK-RSA-SIG]" + hashlib.sha256(data).hexdigest()[:12].encode("ascii")
        return signature == expected

    def sign_file(self, file_path: str, private_key: Any) -> bytes:
        """Sign file SHA-256 digest using mock RSA signature."""
        # TODO: [Cau 2 - Thanh vien 1] tu cai dat thuat toan that tai day
        digest = hashlib.sha256(Path(file_path).read_bytes()).hexdigest().encode("utf-8")
        return self.sign_bytes(digest, private_key)

    def verify_file(self, file_path: str, signature: bytes, public_key: Any) -> bool:
        """Verify mock RSA signature against file SHA-256 digest."""
        # TODO: [Cau 2 - Thanh vien 1] tu cai dat thuat toan that tai day
        digest = hashlib.sha256(Path(file_path).read_bytes()).hexdigest().encode("utf-8")
        return self.verify_bytes(digest, signature, public_key)

    def export_private_key(
        self,
        private_key: dict[str, Any] | str,
        password: str,
        output_path: str | None = None,
    ) -> dict[str, Any]:
        """Create mock passphrase-tagged JSON key export bundle."""
        # TODO: [Cau 2 - Thanh vien 1] tu cai dat thuat toan that tai day
        if not password:
            raise ValueError("Passphrase is required to export private key.")
        payload_dict = (
            {"private_key_pem": private_key}
            if isinstance(private_key, str)
            else dict(private_key)
        )
        bundle = {
            "format": "SFV-MOCK-KEY-V1",
            "algorithm": payload_dict.get("algorithm", "RSA"),
            "is_mock": True,
            "passphrase_tag": hashlib.sha256(password.encode("utf-8")).hexdigest()[:16],
            "ciphertext_b64": base64.b64encode(
                json.dumps(payload_dict).encode("utf-8")
            ).decode("ascii"),
        }
        if output_path:
            Path(output_path).write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        return bundle

    def import_private_key(
        self, input_data: str | dict[str, Any], password: str
    ) -> dict[str, Any]:
        """Load mock passphrase-protected private key JSON from path or dict."""
        # TODO: [Cau 2 - Thanh vien 1] tu cai dat thuat toan that tai day
        if not password:
            raise ValueError("Passphrase is required to import private key.")
        if isinstance(input_data, dict):
            bundle = input_data
        elif isinstance(input_data, str):
            stripped = input_data.strip()
            bundle = (
                json.loads(stripped)
                if stripped.startswith("{")
                else json.loads(Path(input_data).read_text(encoding="utf-8"))
            )
        else:
            raise ValueError("Unsupported encrypted key input.")

        expected_tag = hashlib.sha256(password.encode("utf-8")).hexdigest()[:16]
        if bundle.get("passphrase_tag") != expected_tag:
            raise ValueError("Invalid passphrase for mock key bundle.")
        decoded = base64.b64decode(bundle["ciphertext_b64"]).decode("utf-8")
        res = json.loads(decoded)
        res["is_mock"] = True
        return res
