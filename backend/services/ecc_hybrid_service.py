"""Mock ECC (ECDSA/ECDH), hybrid encryption, and benchmark stub (Cau 2).

Owner: Thanh vien 2 (Cau 2 - Thu / Nhi).
Status: MOCK / STUB. Teammate must replace with real cryptography ECDSA/ECDH/AES + benchmark.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from pathlib import Path
from typing import Any

_VALID_CURVES = {"SECP256R1", "P-256", "SECP384R1", "P-384", "SECP521R1", "P-521"}


class ECCHybridService:
    """Mock ECC and hybrid crypto service preserving exact API contract."""

    @staticmethod
    def _fingerprint(pub_pem: str) -> str:
        digest = hashlib.sha256(pub_pem.strip().encode("utf-8")).hexdigest().upper()
        return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))

    def generate_ecc_keypair(self, curve: str = "SECP256R1") -> dict[str, Any]:
        """Generate mock ECC keypair PEM strings and fingerprint."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        curve_norm = curve.strip().upper()
        if curve_norm not in _VALID_CURVES:
            raise ValueError(f"Unsupported ECC curve: {curve}")
        tag = secrets.token_hex(8).upper()
        pub_str = (
            f"-----BEGIN MOCK ECC PUBLIC KEY-----\n"
            f"MOCK-ECC-{curve_norm}-PUB-{tag}\n"
            f"-----END MOCK ECC PUBLIC KEY-----"
        )
        priv_str = (
            f"-----BEGIN MOCK ECC PRIVATE KEY-----\n"
            f"MOCK-ECC-{curve_norm}-PRIV-{tag}\n"
            f"-----END MOCK ECC PRIVATE KEY-----"
        )
        return {
            "algorithm": "ECC",
            "curve": curve_norm,
            "public_pem": pub_str.encode("utf-8"),
            "private_pem": priv_str.encode("utf-8"),
            "public_key_pem": pub_str,
            "private_key_pem": priv_str,
            "fingerprint": self._fingerprint(pub_str),
            "is_mock": True,
        }

    def ecdsa_sign(self, data: bytes, private_pem: bytes | str) -> bytes:
        """Return mock ECDSA signature bytes."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = private_pem
        return b"[MOCK-ECC-SIG]" + hashlib.sha256(data).hexdigest()[:12].encode("ascii")

    def ecdsa_verify(
        self, data: bytes, signature: bytes, public_pem: bytes | str
    ) -> bool:
        """Verify mock ECDSA signature tag."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = public_pem
        expected = b"[MOCK-ECC-SIG]" + hashlib.sha256(data).hexdigest()[:12].encode("ascii")
        return signature == expected

    def ecdh_derive_shared_key(
        self,
        private_pem: bytes | str,
        peer_public_pem: bytes | str,
        salt: bytes | None = None,
    ) -> bytes:
        """Return deterministic 32-byte mock ECDH shared secret."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = (private_pem, peer_public_pem, salt)
        return b"[MOCK-ECDH-SHARED-KEY-32-BYTES!!]"[:32]

    def wrap_aes_key_rsa(self, aes_key: bytes, recipient_rsa_pub: Any) -> bytes:
        """Return mock RSA-wrapped AES key."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = recipient_rsa_pub
        return b"[MOCK-WRAP-RSA]" + aes_key

    def unwrap_aes_key_rsa(
        self, wrapped_key: bytes, recipient_rsa_priv: Any
    ) -> bytes:
        """Return mock RSA-unwrapped AES key."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = recipient_rsa_priv
        prefix = b"[MOCK-WRAP-RSA]"
        return wrapped_key[len(prefix) :] if wrapped_key.startswith(prefix) else wrapped_key

    def wrap_aes_key_ecc(
        self, aes_key: bytes, recipient_ecc_pub_pem: bytes | str
    ) -> dict[str, Any]:
        """Return mock ECC key wrap bundle."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = recipient_ecc_pub_pem
        return {
            "ephemeral_public_pem": b"-----BEGIN MOCK ECC PUBLIC KEY-----\nMOCK-EPH\n-----END MOCK ECC PUBLIC KEY-----",
            "nonce": b"MOCKNONCE12B",
            "wrapped_key": b"[MOCK-WRAP-ECC]" + aes_key,
            "is_mock": True,
        }

    def unwrap_aes_key_ecc(
        self, wrapped_bundle: dict[str, Any], recipient_ecc_priv_pem: bytes | str
    ) -> bytes:
        """Unwrap mock ECC key wrap bundle."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = recipient_ecc_priv_pem
        wrapped = wrapped_bundle["wrapped_key"]
        if isinstance(wrapped, str):
            wrapped = base64.b64decode(wrapped)
        prefix = b"[MOCK-WRAP-ECC]"
        return wrapped[len(prefix) :] if wrapped.startswith(prefix) else wrapped

    def hybrid_encrypt_bytes(
        self,
        plaintext: bytes,
        recipient_pub: Any,
        scheme: str = "RSA",
    ) -> dict[str, Any]:
        """Return mock hybrid encryption bundle without real AES/RSA/ECC."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = recipient_pub
        scheme_norm = scheme.strip().upper()
        if scheme_norm not in {"RSA", "ECC"}:
            raise ValueError(f"Unsupported hybrid scheme: {scheme}")
        return {
            "scheme": scheme_norm,
            "is_mock": True,
            "nonce_b64": base64.b64encode(b"MOCKNONCE12B").decode("ascii"),
            "wrapped_key_b64": base64.b64encode(
                f"[MOCK-WRAPPED-{scheme_norm}]".encode("ascii")
            ).decode("ascii"),
            "ciphertext_b64": base64.b64encode(b"[MOCK-HYBRID]" + plaintext).decode(
                "ascii"
            ),
        }

    def hybrid_decrypt_bytes(
        self, encrypted_bundle: dict[str, Any], recipient_priv: Any
    ) -> bytes:
        """Decode mock hybrid encryption bundle."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = recipient_priv
        raw = base64.b64decode(encrypted_bundle["ciphertext_b64"])
        prefix = b"[MOCK-HYBRID]"
        return raw[len(prefix) :] if raw.startswith(prefix) else raw

    def hybrid_encrypt_file(
        self,
        input_path: str,
        output_path: str,
        recipient_pub: Any,
        scheme: str = "RSA",
    ) -> dict[str, Any]:
        """Mock hybrid file encryption writing tagged ciphertext to output_path."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        plaintext = Path(input_path).read_bytes()
        bundle = self.hybrid_encrypt_bytes(plaintext, recipient_pub, scheme=scheme)
        Path(output_path).write_bytes(base64.b64decode(bundle["ciphertext_b64"]))
        return {k: v for k, v in bundle.items() if k != "ciphertext_b64"}

    def hybrid_decrypt_file(
        self,
        input_path: str,
        output_path: str,
        recipient_priv: Any,
        metadata: dict[str, Any],
    ) -> None:
        """Mock hybrid file decryption reading output_path."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        bundle = dict(metadata)
        bundle["ciphertext_b64"] = base64.b64encode(
            Path(input_path).read_bytes()
        ).decode("ascii")
        Path(output_path).write_bytes(self.hybrid_decrypt_bytes(bundle, recipient_priv))

    def benchmark_rsa_vs_ecc(self, iterations: int = 5) -> list[dict[str, Any]]:
        """Return static 5-column mock RSA vs ECC benchmark rows for UI tables."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        _ = iterations
        return [
            {
                "algorithm": "[MOCK] RSA-2048",
                "key_size_bits": 2048,
                "keygen_ms": 95.4,
                "sign_ms": 1.85,
                "verify_ms": 0.12,
                "equivalent_security": "112-bit",
                "is_mock": True,
            },
            {
                "algorithm": "[MOCK] RSA-3072",
                "key_size_bits": 3072,
                "keygen_ms": 280.1,
                "sign_ms": 4.92,
                "verify_ms": 0.19,
                "equivalent_security": "128-bit",
                "is_mock": True,
            },
            {
                "algorithm": "[MOCK] ECC-P256",
                "key_size_bits": 256,
                "keygen_ms": 0.42,
                "sign_ms": 0.18,
                "verify_ms": 0.35,
                "equivalent_security": "128-bit",
                "is_mock": True,
            },
            {
                "algorithm": "[MOCK] ECC-P384",
                "key_size_bits": 384,
                "keygen_ms": 0.89,
                "sign_ms": 0.41,
                "verify_ms": 0.78,
                "equivalent_security": "192-bit",
                "is_mock": True,
            },
        ]
