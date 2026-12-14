"""File SHA-256 helper and mock manifest signing service (Cau 3).

Owner: Thanh vien 1 (Cau 3 - Thu / Nhi / Tho).
Status: MOCK / STUB for digital signature integration (SHA-256 helper preserved for Cau 1).
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any


class FileSignService:
    """Service providing SHA-256 file hashing and mock manifest sign/verify."""

    def compute_file_sha256(self, file_path: str) -> str:
        """Stream file_path in chunks and return its SHA-256 hex digest."""
        hasher = hashlib.sha256()
        with open(file_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                hasher.update(chunk)
        return hasher.hexdigest()

    def compute_bytes_sha256(self, data: bytes) -> str:
        """Compute SHA-256 hex digest for an in-memory bytes buffer."""
        return hashlib.sha256(data).hexdigest()

    def sign_file_manifest(
        self,
        file_hash_hex: str,
        metadata: dict[str, Any],
        private_key: Any,
        algorithm: str = "RSA",
    ) -> dict[str, Any]:
        """Return mock signed file manifest without real RSA/ECC signature."""
        # TODO: [Cau 3 - Thanh vien 1] tu cai dat thuat toan that tai day
        _ = private_key
        algo = algorithm.upper()
        mock_sig = f"[MOCK-MANIFEST-SIG-{algo}:{file_hash_hex[:12]}]".encode("ascii")
        return {
            "algorithm": algo,
            "sha256_hash": file_hash_hex,
            "metadata": metadata,
            "signature_b64": base64.b64encode(mock_sig).decode("ascii"),
            "is_mock": True,
        }

    def verify_file_manifest(
        self,
        file_hash_hex: str,
        manifest: dict[str, Any],
        public_key: Any,
    ) -> bool:
        """Verify mock manifest hash and mock signature prefix."""
        # TODO: [Cau 3 - Thanh vien 1] tu cai dat thuat toan that tai day
        _ = public_key
        expected_hash = str(manifest.get("sha256_hash", "")).lower()
        if not expected_hash or expected_hash != file_hash_hex.lower():
            return False
        sig_b64 = manifest.get("signature_b64", "")
        if not sig_b64:
            return False
        try:
            decoded = base64.b64decode(sig_b64).decode("ascii")
        except Exception:
            return False
        return decoded.startswith("[MOCK-MANIFEST-SIG-") and file_hash_hex[:12] in decoded
