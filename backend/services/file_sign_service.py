"""File integrity hashing and signature integration for upload/download (Cau 3).

Owner: Thanh vien 1 (Cau 3 - Thu / Nhi / Tho).
"""

from __future__ import annotations

from typing import Any


class FileSignService:
    """Service integrating SHA-256 hashing and Cau 2 digital signatures for file storage."""

    def compute_file_sha256(self, file_path: str) -> str:
        """Stream file_path in chunks and return its SHA-256 hex digest."""
        raise NotImplementedError("TODO: implement streaming SHA-256 hash")

    def sign_file_manifest(
        self,
        file_hash_hex: str,
        metadata: dict[str, Any],
        private_key: Any,
        algorithm: str = "RSA",
    ) -> dict[str, Any]:
        """Sign file SHA-256 digest and metadata, returning signed manifest fields."""
        raise NotImplementedError("TODO: implement manifest signing")

    def verify_file_manifest(
        self,
        file_hash_hex: str,
        manifest: dict[str, Any],
        public_key: Any,
    ) -> bool:
        """Verify digital signature and SHA-256 hash on downloaded file."""
        raise NotImplementedError("TODO: implement manifest signature verification")
