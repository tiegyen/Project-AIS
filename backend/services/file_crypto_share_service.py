"""Mock Diffie-Hellman, chunk AES-GCM, and zero-knowledge share service (Cau 3).

Owner: Thanh vien 3 (Cau 3 - Thu / Nhi / Tho).
Status: MOCK / STUB. Teammate must replace with self-implemented DH + AES-GCM + key re-wrap.
"""

from __future__ import annotations

import base64
import struct
from typing import Any

from backend.models.models import FileShare, db, utcnow_naive

# Placeholder constants for mock DH interface compatibility
DEFAULT_DH_PRIME = 23
DEFAULT_DH_GENERATOR = 5


class FileCryptoShareService:
    """Mock service for DH channel keys, chunk AES-GCM, sharing, and revocation."""

    def dh_generate_keypair(
        self, p: int | None = None, g: int = DEFAULT_DH_GENERATOR
    ) -> tuple[int, int]:
        """Return mock Diffie-Hellman (private_exp, public_value) pair."""
        # TODO: [Cau 3 - Thanh vien 3] tu cai dat thuat toan that tai day
        _ = (p, g)
        return (6, 8)

    def dh_compute_shared_secret(
        self, private_exp: int, peer_public: int, p: int | None = None
    ) -> int:
        """Return mock shared Diffie-Hellman integer secret."""
        # TODO: [Cau 3 - Thanh vien 3] tu cai dat thuat toan that tai day
        _ = (private_exp, peer_public, p)
        return 2

    def derive_session_key(self, shared_secret: int) -> bytes:
        """Return deterministic 32-byte mock session key."""
        # TODO: [Cau 3 - Thanh vien 3] tu cai dat thuat toan that tai day
        _ = shared_secret
        return b"[MOCK-DH-SESSION-KEY-32-BYTES!!]"[:32]

    def derive_chunk_nonce(self, base_nonce_8b: bytes, chunk_index: int) -> bytes:
        """Return 12-byte mock chunk nonce."""
        # TODO: [Cau 3 - Thanh vien 3] tu cai dat thuat toan that tai day
        if len(base_nonce_8b) != 8:
            raise ValueError("base_nonce_8b must be exactly 8 bytes.")
        if chunk_index < 0:
            raise ValueError("chunk_index must be non-negative.")
        return base_nonce_8b + struct.pack(">I", chunk_index)

    def encrypt_chunk_gcm(
        self,
        file_key: bytes,
        base_nonce_8b: bytes,
        chunk_index: int,
        chunk_data: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """Return mock tagged chunk bytes without real AES-GCM encryption."""
        # TODO: [Cau 3 - Thanh vien 3] tu cai dat thuat toan that tai day
        _ = (file_key, aad)
        _ = self.derive_chunk_nonce(base_nonce_8b, chunk_index)
        return b"[MOCK-GCM]" + chunk_data

    def decrypt_chunk_gcm(
        self,
        file_key: bytes,
        base_nonce_8b: bytes,
        chunk_index: int,
        encrypted_chunk: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """Strip mock chunk tag and return chunk bytes."""
        # TODO: [Cau 3 - Thanh vien 3] tu cai dat thuat toan that tai day
        _ = (file_key, aad)
        _ = self.derive_chunk_nonce(base_nonce_8b, chunk_index)
        prefix = b"[MOCK-GCM]"
        return (
            encrypted_chunk[len(prefix) :]
            if encrypted_chunk.startswith(prefix)
            else encrypted_chunk
        )

    def rewrap_file_key_for_share(
        self,
        owner_wrapped_key: bytes | dict[str, Any] | str,
        owner_private_key: Any,
        recipient_public_key: Any,
        scheme: str = "RSA",
    ) -> dict[str, Any]:
        """Return mock re-wrapped key payload for recipient sharing."""
        # TODO: [Cau 3 - Thanh vien 3] tu cai dat thuat toan that tai day
        _ = (owner_wrapped_key, owner_private_key, recipient_public_key)
        scheme_norm = scheme.strip().upper()
        if scheme_norm not in {"RSA", "ECC"}:
            raise ValueError(f"Unsupported share wrap scheme: {scheme}")
        mock_wrapped = f"[MOCK-REWRAP-{scheme_norm}]".encode("ascii")
        return {
            "scheme": scheme_norm,
            "recipient_wrapped_key_b64": base64.b64encode(mock_wrapped).decode("ascii"),
            "is_mock": True,
        }

    def revoke_file_share(self, file_id: str | int, recipient_user_id: int) -> bool:
        """Mark FileShare record as revoked in SQLite DB for UI/API compatibility."""
        share = FileShare.query.filter_by(
            file_id=int(file_id), recipient_id=int(recipient_user_id), is_revoked=False
        ).first()
        if share is None:
            return False
        share.is_revoked = True
        share.revoked_at = utcnow_naive()
        db.session.commit()
        return True
