"""Diffie-Hellman transport handshake, chunked AES-GCM, and zero-knowledge file sharing (Cau 3).

Owner: Thanh vien 3 (Cau 3 - Thu / Nhi / Tho).
Constraints:
- MUST self-implement Diffie-Hellman key agreement.
- AES-GCM may use standard libraries (cryptography / pycryptodome).
- Server must NEVER see plaintext file_key or plaintext file content.
"""

from __future__ import annotations

from typing import Any


class FileCryptoShareService:
    """Service handling DH channel keys, per-chunk AES-GCM, sharing, and revocation."""

    def dh_generate_keypair(self, p: int, g: int = 2) -> tuple[int, int]:
        """Generate Diffie-Hellman (private_exp, public_value) over prime modulus p."""
        raise NotImplementedError("TODO: implement custom DH keypair generation")

    def dh_compute_shared_secret(
        self, private_exp: int, peer_public: int, p: int
    ) -> int:
        """Compute shared Diffie-Hellman secret (peer_public ** private_exp mod p)."""
        raise NotImplementedError("TODO: implement custom DH shared secret")

    def derive_session_key(self, shared_secret: int) -> bytes:
        """Derive a 32-byte AES session key from the DH shared secret via SHA-256/HKDF."""
        raise NotImplementedError("TODO: implement session key derivation")

    def derive_chunk_nonce(self, base_nonce_8b: bytes, chunk_index: int) -> bytes:
        """Construct unique 12-byte GCM nonce from 8-byte base_nonce and 4-byte index."""
        raise NotImplementedError("TODO: implement deterministic per-chunk nonce")

    def encrypt_chunk_gcm(
        self,
        file_key: bytes,
        base_nonce_8b: bytes,
        chunk_index: int,
        chunk_data: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """Encrypt a single file chunk using AES-GCM with unique nonce and optional AAD."""
        raise NotImplementedError("TODO: implement chunk AES-GCM encryption")

    def decrypt_chunk_gcm(
        self,
        file_key: bytes,
        base_nonce_8b: bytes,
        chunk_index: int,
        encrypted_chunk: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """Decrypt and authenticate a single AES-GCM encrypted file chunk."""
        raise NotImplementedError("TODO: implement chunk AES-GCM decryption")

    def rewrap_file_key_for_share(
        self,
        owner_wrapped_key: bytes,
        owner_private_key: Any,
        recipient_public_key: Any,
        scheme: str = "RSA",
    ) -> dict[str, Any]:
        """Client-side unwrap owner key and re-wrap file_key with recipient public key."""
        raise NotImplementedError("TODO: implement zero-knowledge key re-wrapping")

    def revoke_file_share(self, file_id: str, recipient_user_id: int) -> bool:
        """Revoke share permission for recipient_user_id on file_id."""
        raise NotImplementedError("TODO: implement share revocation")
