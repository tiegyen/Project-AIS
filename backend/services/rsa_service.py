"""Self-implemented RSA service with Miller-Rabin, key management, and file signing (Cau 2).

Owner: Thanh vien 1 (Cau 2 - Thu / Nhi).
Constraint: MUST self-implement Miller-Rabin primality testing, RSA key generation,
encryption/decryption, and signing/verification without external RSA libraries.
"""

from __future__ import annotations

from typing import Any


class RSAService:
    """Service for custom RSA primitives, password-protected key storage, and file signing."""

    def is_probable_prime(self, n: int, rounds: int = 40) -> bool:
        """Check primality of integer n using k-round Miller-Rabin test."""
        raise NotImplementedError("TODO: implement Miller-Rabin primality test")

    def generate_keypair(self, bits: int = 2048) -> dict[str, Any]:
        """Generate an RSA keypair dictionary containing public and private components."""
        raise NotImplementedError("TODO: implement custom RSA key generation")

    def encrypt(self, data: bytes, public_key: tuple[int, int]) -> bytes:
        """Encrypt small byte payload with RSA public key (e, n)."""
        raise NotImplementedError("TODO: implement RSA encryption with padding")

    def decrypt(self, ciphertext: bytes, private_key: tuple[int, int]) -> bytes:
        """Decrypt ciphertext bytes with RSA private key (d, n)."""
        raise NotImplementedError("TODO: implement RSA decryption with unpadding")

    def sign_file(self, file_path: str, private_key: tuple[int, int]) -> bytes:
        """Compute SHA-256 of file_path and sign digest using RSA private key."""
        raise NotImplementedError("TODO: implement RSA file signing")

    def verify_file(
        self, file_path: str, signature: bytes, public_key: tuple[int, int]
    ) -> bool:
        """Verify RSA signature against current SHA-256 digest of file_path."""
        raise NotImplementedError("TODO: implement RSA file verification")

    def export_private_key(
        self, private_key: dict[str, Any], password: str, output_path: str
    ) -> None:
        """Encrypt private key using password-derived key and write to output_path."""
        raise NotImplementedError("TODO: implement password-protected key export")

    def import_private_key(
        self, input_path: str, password: str
    ) -> dict[str, Any]:
        """Load and decrypt password-protected private key from input_path."""
        raise NotImplementedError("TODO: implement password-protected key import")

    def get_key_fingerprint(self, public_key: tuple[int, int]) -> str:
        """Compute SHA-256 hex fingerprint of the RSA public key."""
        raise NotImplementedError("TODO: implement public key fingerprint")
