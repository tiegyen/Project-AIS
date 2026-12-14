"""ECC (ECDSA/ECDH), hybrid AES+RSA/ECC encryption, and RSA vs ECC benchmark (Cau 2).

Owner: Thanh vien 2 (Cau 2 - Thu / Nhi).
Note: Standard libraries (cryptography / pycryptodome) are permitted for ECC and AES.
"""

from __future__ import annotations

from typing import Any


class ECCHybridService:
    """Service for ECDSA/ECDH operations, hybrid file encryption, and performance benchmarking."""

    def generate_ecc_keypair(self, curve: str = "SECP256R1") -> dict[str, bytes]:
        """Generate an ECC keypair and return PEM-encoded public/private bytes."""
        raise NotImplementedError("TODO: implement ECC keypair generation")

    def ecdsa_sign(self, data: bytes, private_pem: bytes) -> bytes:
        """Sign data bytes with an ECDSA private key."""
        raise NotImplementedError("TODO: implement ECDSA signing")

    def ecdsa_verify(
        self, data: bytes, signature: bytes, public_pem: bytes
    ) -> bool:
        """Verify ECDSA signature using signer public key PEM."""
        raise NotImplementedError("TODO: implement ECDSA verification")

    def ecdh_derive_shared_key(
        self,
        private_pem: bytes,
        peer_public_pem: bytes,
        salt: bytes | None = None,
    ) -> bytes:
        """Run ECDH key agreement and HKDF to derive a 32-byte symmetric key."""
        raise NotImplementedError("TODO: implement ECDH shared key derivation")

    def wrap_aes_key_rsa(
        self, aes_key: bytes, recipient_rsa_pub: tuple[int, int]
    ) -> bytes:
        """Wrap random AES file key using recipient RSA public key."""
        raise NotImplementedError("TODO: implement AES key wrapping with RSA")

    def wrap_aes_key_ecc(
        self, aes_key: bytes, recipient_ecc_pub_pem: bytes
    ) -> dict[str, bytes]:
        """Wrap random AES file key using ephemeral ECDH + HKDF + AES key wrapping."""
        raise NotImplementedError("TODO: implement AES key wrapping with ECC")

    def hybrid_encrypt_file(
        self,
        input_path: str,
        output_path: str,
        recipient_pub: Any,
        scheme: str = "RSA",
    ) -> dict[str, Any]:
        """Encrypt file with random AES key and wrap AES key via RSA or ECC."""
        raise NotImplementedError("TODO: implement hybrid file encryption")

    def hybrid_decrypt_file(
        self,
        input_path: str,
        output_path: str,
        recipient_priv: Any,
        metadata: dict[str, Any],
    ) -> None:
        """Unwrap AES key with recipient private key and decrypt file."""
        raise NotImplementedError("TODO: implement hybrid file decryption")

    def benchmark_rsa_vs_ecc(self, iterations: int = 5) -> list[dict[str, Any]]:
        """Measure key size, keygen time, sign time, verify time for RSA vs ECC."""
        raise NotImplementedError("TODO: implement RSA vs ECC benchmark")
