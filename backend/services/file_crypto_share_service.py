"""Mock Diffie-Hellman, chunk AES-GCM, and zero-knowledge share service (Cau 3).

Owner: Thanh vien 3 (Cau 3 - Thu / Nhi / Tho).
Status: MOCK / STUB. Teammate must replace with self-implemented DH + AES-GCM + key re-wrap.
"""

from __future__ import annotations

import base64
import struct
from typing import Any

from backend.models.models import FileShare, db, utcnow_naive
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import secrets
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Placeholder constants for mock DH interface compatibility
DEFAULT_DH_PRIME = int(
    """
    FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
    29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
    EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
    E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
    EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE65381
    FFFFFFFF FFFFFFFF
    """.replace(" ", "").replace("\n", ""),
    16,
)

DEFAULT_DH_GENERATOR = 2


class FileCryptoShareService:
    """Service for DH channel keys, chunk AES-GCM, sharing, and revocation."""

    def dh_generate_keypair(
        self, p: int | None = None, g: int = DEFAULT_DH_GENERATOR
    ) -> tuple[int, int]:
        """Generate a Diffie-Hellman private exponent and public value."""
        if p is None:
            p = DEFAULT_DH_PRIME
            
        if isinstance(p, bool) or not isinstance(p, int):
            raise TypeError("p must be an integer.")
        
        if p <= 5:
            raise ValueError("p must be greater than 5.")
        
        if isinstance(g, bool) or not isinstance(g, int):
            raise TypeError("g must be an integer.")
        
        if not 2 <= g <= p - 2:
            raise ValueError("g must be between 2 and p - 2.")
        
        if p == DEFAULT_DH_PRIME:
            q = (p - 1) // 2
            private_exp = secrets.randbelow(q - 3) + 2
        else:
            private_exp = secrets.randbelow(p - 3) + 2
            
        public_value = pow(g, private_exp, p)
        
        return private_exp, public_value
        

    def dh_compute_shared_secret(
        self, private_exp: int, peer_public: int, p: int | None = None
    ) -> int:
        """Compute the shared Diffie-Hellman secret."""
        
        if p is None:
            p = DEFAULT_DH_PRIME
            
        if isinstance(p, bool) or not isinstance(p, int):
            raise TypeError("p must be an integer.")
        
        if p <= 5:
            raise ValueError("p must be greater than 5.")
        
        if isinstance(private_exp, bool) or not isinstance(private_exp, int):
            raise TypeError("private_exp must be an integer.")
        
        if not 2 <= private_exp <= p - 2:
            raise ValueError("private_exp is outside the valid range [2, p - 2].")
        
        if isinstance(peer_public, bool) or not isinstance(peer_public, int):
            raise TypeError("peer_public must be an integer.")
        
        if not 2 <= peer_public <= p - 2:
            raise ValueError("peer_public is outside the valid range.")
        
        if p == DEFAULT_DH_PRIME:
            q = (p - 1) // 2
            
            if pow(peer_public, q, p) != 1:
                raise ValueError("peer_public is not in the expected subgroup.")
            
        shared_secret = pow(peer_public, private_exp, p)
        
        if shared_secret == 1:
            raise ValueError("Invalid shared secret.")
        
        return shared_secret

    def derive_session_key(self, shared_secret: int) -> bytes:
        """Derive a 32-byte session key using HKDF-SHA256."""
        if isinstance(shared_secret, bool) or not isinstance(shared_secret, int):
            raise TypeError("shared_secret must be an integer.")
        
        if shared_secret <= 1:
            raise ValueError("shared_secret must be greater than 1.")
        
        secret_bytes = shared_secret.to_bytes(
            (shared_secret.bit_length() + 7) // 8,
            byteorder="big"
        )
        
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"AIS-Project-DH-HKDF-SHA256-v1",
            info=b"file-transfer-session-key",
        )
        
        return hkdf.derive(secret_bytes)

    def derive_chunk_nonce(self, base_nonce_8b: bytes, chunk_index: int) -> bytes:
        """
    Generate a unique 12-byte AES-GCM nonce for each chunk.
    Format:
        8-byte base nonce + 4-byte chunk index (big-endian).
    """
        if not isinstance(base_nonce_8b, bytes):
            raise TypeError("base_nonce_8b must be bytes.")
        
        if len(base_nonce_8b) != 8:
            raise ValueError("base_nonce_8b must be exactly 8 bytes.")
        
        if isinstance(chunk_index, bool) or not isinstance(chunk_index, int):
            raise TypeError("chunk_index must be an integer.")
        
        if not 0 <= chunk_index <= 0xFFFFFFFF:
            raise ValueError("chunk_index must be between 0 and 2^32 - 1.")
        
        return base_nonce_8b + chunk_index.to_bytes(4, byteorder="big")

    def encrypt_chunk_gcm(
        self,
        file_key: bytes,
        base_nonce_8b: bytes,
        chunk_index: int,
        chunk_data: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """
        Encrypt one file chunk using AES-256-GCM.

        Returns:
            Ciphertext concatenated with a 16-byte authentication tag.
        """
        if not isinstance(file_key, bytes):
            raise TypeError("file_key must be bytes.")
        
        if len(file_key) != 32:
            raise ValueError("file_key must be exactly 32 bytes.")
        
        if not isinstance(chunk_data, bytes):
            raise TypeError("chunk_data must be bytes.")
        
        if not isinstance(aad, bytes):
            raise TypeError("aad must be bytes.")
        
        nonce = self.derive_chunk_nonce(base_nonce_8b, chunk_index)
        
        aesgcm = AESGCM(file_key)
        
        encrypted_chunk = aesgcm.encrypt(nonce, chunk_data, aad)
        
        return encrypted_chunk
        

    def decrypt_chunk_gcm(
        self,
        file_key: bytes,
        base_nonce_8b: bytes,
        chunk_index: int,
        encrypted_chunk: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """
        Decrypt one file chunk using AES-256-GCM.
        """
        if not isinstance(file_key, bytes):
            raise TypeError("file_key must be bytes.")
        
        if len(file_key) != 32:
            raise ValueError("file_key must be exactly 32 bytes.")
        
        if not isinstance(encrypted_chunk, bytes):
            raise TypeError("encrypted_chunk must be bytes.")
        
        if not isinstance(aad, bytes):
            raise TypeError("aad must be bytes.")
        
        nonce = self.derive_chunk_nonce(base_nonce_8b, chunk_index)
        
        aesgcm = AESGCM(file_key)
        
        return aesgcm.decrypt(nonce, encrypted_chunk, aad) 
        

    def rewrap_file_key_for_share(
        self,
        owner_wrapped_key: bytes | dict[str, Any] | str,
        owner_private_key: Any,
        recipient_public_key: Any,
        scheme: str = "RSA",
    ) -> dict[str, Any]:
        """Return mock re-wrapped key payload for recipient sharing."""
        # TODO: [Cau 3 - Thanh vien 3] tu cai dat thuat toan that tai day
        # [waiting for mem01]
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
        """Revoke an active file share."""
        if isinstance(file_id, bool):
            raise TypeError("file_id must be an integer or string.")
        
        if isinstance(recipient_user_id, bool) or not isinstance(recipient_user_id, int):
            raise TypeError("recipient_user_id must be an integer.")
        
        try:
            file_id_int = int(file_id)
        except (TypeError, ValueError):
            raise ValueError("file_id must be a valid integer.")
        
        if file_id_int <= 0:
            raise ValueError("file_id must be greater than 0.")
        
        share = FileShare.query.filter_by(
            file_id = file_id_int,
            recipient_id = recipient_user_id,
            is_revoked = False,
        ).first()
        
        if share is None:
            return False
        
        share.is_revoked = True
        share.revoked_at = utcnow_naive()
        
        try:
            db.session.commit()
        except Exception:
            db.session.rollback()
            raise
        
        return True
