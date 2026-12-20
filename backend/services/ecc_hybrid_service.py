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

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

_VALID_CURVES = {"SECP256R1", "P-256", "SECP384R1", "P-384", "SECP521R1", "P-521"}


class ECCHybridService:
    """Mock ECC and hybrid crypto service preserving exact API contract."""

    @staticmethod
    def _fingerprint(pub_pem: str) -> str:
        digest = hashlib.sha256(pub_pem.strip().encode("utf-8")).hexdigest().upper()
        return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))

    def generate_ecc_keypair(self, curve: str = "SECP256R1") -> dict[str, Any]:
        """Generate a real ECC keypair and return PEM keys and fingerprint."""
        # TODO: 
        curve_norm = curve.strip().upper()
        
        curve_map = {
            "SECP256R1": ec.SECP256R1(),
            "P-256": ec.SECP256R1(),
            "SECP384R1": ec.SECP384R1(),
            "P-384": ec.SECP384R1(),
            "SECP521R1": ec.SECP521R1(),
            "P-521": ec.SECP521R1(),
        }
        
        curve_class = curve_map.get(curve_norm)
        
        if curve_class is None:
            raise ValueError(f"Unsupported ECC curve: {curve}")
        
        private_key = ec.generate_private_key(curve_class)
        
        public_key = private_key.public_key()
        
        private_pem = private_key.private_bytes(
            encoding = serialization.Encoding.PEM,
            format = serialization.PrivateFormat.PKCS8,
            encryption_algorithm = serialization.NoEncryption(),
        )
        
        public_pem = public_key.public_bytes(
            encoding = serialization.Encoding.PEM,
            format = serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        
        private_pem_str = private_pem.decode("utf-8")
        public_pem_str = public_pem.decode("utf-8") 

        return {
            'algorithm': 'ECC',
            'curve': curve_norm if curve_norm.startswith("SECP") else {
                "P-256": "SECP256R1",
                "P-384": "SECP384R1",
                "P-521": "SECP521R1",
            }[curve_norm],
            "public_pem": public_pem,
            "private_pem": private_pem,
            "public_key_pem": public_pem_str,
            "private_key_pem": private_pem_str,
            "fingerprint": self._fingerprint(public_pem_str),
            "is_mock": False,
        }

    def ecdsa_sign(self, data: bytes, private_pem: bytes | str) -> bytes:
        """Return mock ECDSA signature bytes."""
        # TODO: 
        if isinstance(private_pem, str):
            private_pem = private_pem.encode("utf-8")
            
        private_key = serialization.load_pem_private_key(
            private_pem,
            password=None,
        )
        
        if not isinstance(private_key, ec.EllipticCurvePrivateKey):
            raise ValueError("The provided private key is not an ECC private key.")
        
        signature = private_key.sign(
            data,
            ec.ECDSA(hashes.SHA256()),
        )
        return signature

    def ecdsa_verify(
        self, data: bytes, signature: bytes, public_pem: bytes | str
    ) -> bool:
        """Verify mock ECDSA signature tag using SHA-256."""
        # TODO: 
        if isinstance(public_pem, str):
            public_pem = public_pem.encode("utf-8")
        
        try:
            public_key = serialization.load_pem_public_key(public_pem)
            
            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                raise ValueError("The provided public key is not an ECC public key.")
            
            public_key.verify(
                signature,
                data,
                ec.ECDSA(hashes.SHA256()),
            )
            return True
        except InvalidSignature:
            return False
        

    def ecdh_derive_shared_key(
        self,
        private_pem: bytes | str,
        peer_public_pem: bytes | str,
        salt: bytes | None = None,
    ) -> bytes:
        """Derive a 32-byte shared key using ECDH and HKDF-SHA256."""
        # TODO:
        
        if isinstance(private_pem, str):
            private_pem = private_pem.encode("utf-8")
            
        if isinstance(peer_public_pem, str):
            peer_public_pem = peer_public_pem.encode("utf-8")
            
        private_key = serialization.load_pem_private_key(
            private_pem,
            password=None,
        )
        peer_public_key = serialization.load_pem_public_key(
            peer_public_pem
        )
        
        if not isinstance(private_key, ec.EllipticCurvePrivateKey):
            raise ValueError("The provided private key is not an ECC private key.")
        
        if not isinstance(peer_public_key, ec.EllipticCurvePublicKey):
            raise ValueError("The provided public key is not an ECC public key.")
        
        if private_key.curve.name != peer_public_key.curve.name:
            raise ValueError("The ECC keys must use the same curve.")
        
        shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)
        
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"SecureFileVault-ECDH",
        ).derive(shared_secret)
        
        return derived_key
        

    def wrap_aes_key_rsa(self, aes_key: bytes, recipient_rsa_pub: Any) -> bytes:
        """Return mock RSA-wrapped AES key."""
        # TODO:
         # [chờ mem01]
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
        """Wrap an AES-256 key using ephemeral ECDH and AES-GCM."""
        # TODO:
        if len(aes_key) != 32:
            raise ValueError("AES-256 keys must be exactly 32 bytes long.")
        
        if isinstance(recipient_ecc_pub_pem, str):
            recipient_ecc_pub_pem = recipient_ecc_pub_pem.encode("utf-8")
            
        recipient_public_key = serialization.load_pem_public_key(
            recipient_ecc_pub_pem
        )
        
        if not isinstance(recipient_public_key, ec.EllipticCurvePublicKey):
            raise ValueError("The provided public key is not an ECC public key.")
        
        ephemeral_private_key = ec.generate_private_key(
            recipient_public_key.curve
        )
        
        ephemeral_public_key = ephemeral_private_key.public_key()
        
        ephemeral_public_pem = ephemeral_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format = serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        
        shared_secret = ephemeral_private_key.exchange(
            ec.ECDH(),
            recipient_public_key,
        )
        
        salt = secrets.token_bytes(16)
        
        wrapping_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"SecureFileVault-ECC-AES-KEY-WRAP-v1",
        ).derive(shared_secret)
        
        nonce = secrets.token_bytes(12)
        
        aad = b"SecureFileVault-ECC-AES-KEY-WRAP-v1"
        
        wrapped_key = AESGCM(wrapping_key).encrypt(
            nonce,
            aes_key,
            aad,
        )
        
        return {
            "ephemeral_public_pem": ephemeral_public_pem,
            "salt": salt,
            "nonce": nonce,
            "wrapped_key": wrapped_key,
            "is_mock": False,
        }
        

    def unwrap_aes_key_ecc(
        self, wrapped_bundle: dict[str, Any], recipient_ecc_priv_pem: bytes | str
    ) -> bytes:
        """Unwrap mock ECC key wrap bundle."""
        """Unwrap an AES-256 key using recipient ECC private key."""
        # TODO: 
        if isinstance(recipient_ecc_priv_pem, str):
            recipient_ecc_priv_pem = recipient_ecc_priv_pem.encode("utf-8")
            
        recipient_private_key = serialization.load_pem_private_key(
            recipient_ecc_priv_pem,
            password=None,
        )
        
        if not isinstance(recipient_private_key, ec.EllipticCurvePrivateKey):
            raise ValueError("Recipient private key must be an ECC private key.")
        
        
        ephemeral_pem = wrapped_bundle["ephemeral_public_pem"]
        
        if isinstance(ephemeral_pem, str):
            if ephemeral_pem.startswith("-----BEGIN"):
                ephemeral_pem = ephemeral_pem.encode("utf-8")
            else:
                ephemeral_pem = base64.b64decode(ephemeral_pem, validate=True)
        
        ephemeral_public_key = serialization.load_pem_public_key(ephemeral_pem)
        
        if not isinstance(ephemeral_public_key, ec.EllipticCurvePublicKey):
            raise ValueError("Ephemeral public key must be an ECC public key.")
        
        if recipient_private_key.curve.name != ephemeral_public_key.curve.name:
            raise ValueError("ECC keys must use the same curve.")
        
        def decode_bundle_value(value: bytes | str) -> bytes:
            if isinstance(value, bytes):
                return value
            return base64.b64decode(value, validate=True)
        
        salt = decode_bundle_value(wrapped_bundle["salt"])
        nonce = decode_bundle_value(wrapped_bundle["nonce"])
        wrapped_key = decode_bundle_value(wrapped_bundle["wrapped_key"])
        
        shared_secret = recipient_private_key.exchange(
            ec.ECDH(),
            ephemeral_public_key,
        )
        
        info= b"SecureFileVault-ECC-AES-KEY-WRAP-v1"
        
        wrapping_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=info,
        ).derive(shared_secret)
                
        try:
            aes_key = AESGCM(wrapping_key).decrypt(nonce, wrapped_key, info)
        except InvalidTag as exc:
            raise ValueError("Unable to unwrap AES key: authentication failed.") from exc
        
        if len(aes_key) != 32:
            raise ValueError("Recovered AES key must be 32 bytes long.")
        
        return aes_key
        

    def hybrid_encrypt_bytes(
        self,
        plaintext: bytes,
        recipient_pub: Any,
        scheme: str = "RSA",
    ) -> dict[str, Any]:
        """Encrypt data with AES-GCM and wrap AES key using RSA or ECC."""
        # TODO: 
        scheme_norm = scheme.strip().upper()
        if scheme_norm not in {"RSA", "ECC"}:
         raise ValueError(f"Unsupported hybrid scheme: {scheme}")
        
        if scheme_norm == "RSA":
         return {
            "scheme": "RSA",
            "is_mock": True,
            "nonce_b64": base64.b64encode(
                b"MOCKNONCE12B"
            ).decode("ascii"),
            "wrapped_key_b64": base64.b64encode(
                b"[MOCK-WRAPPED-RSA]"
            ).decode("ascii"),
            "ciphertext_b64": base64.b64encode(
                b"[MOCK-HYBRID]" + plaintext
            ).decode("ascii"),
        }
         
        aes_key = secrets.token_bytes(32)
        data_nonce = secrets.token_bytes(12)
        aad = b"SecureFileVault-HYBRID-AES-GCM-v1"
        ciphertext = AESGCM(aes_key).encrypt(data_nonce, plaintext, aad)
        
        
        wrapped_bundle = self.wrap_aes_key_ecc(aes_key, recipient_pub)
        ephemeral_pem = wrapped_bundle["ephemeral_public_pem"]
        
        if isinstance(ephemeral_pem, bytes):
            ephemeral_pem = ephemeral_pem.decode("utf-8")
        return {
        "scheme": "ECC",
        "is_mock": False,

        
        "nonce_b64": base64.b64encode(
            data_nonce
        ).decode("ascii"),

        "ciphertext_b64": base64.b64encode(
            ciphertext
        ).decode("ascii"),

        
        "wrapped_key_b64": base64.b64encode(
            wrapped_bundle["wrapped_key"]
        ).decode("ascii"),

        "ephemeral_public_pem": ephemeral_pem,

        "salt_b64": base64.b64encode(
            wrapped_bundle["salt"]
        ).decode("ascii"),

        "wrap_nonce_b64": base64.b64encode(
            wrapped_bundle["nonce"]
        ).decode("ascii"),
    }

    
    def hybrid_decrypt_bytes(
        self,
        encrypted_bundle: dict[str, Any],
        recipient_priv: Any,
    ) -> bytes:
        """Decrypt hybrid payload using RSA mock or real ECC."""

        scheme = encrypted_bundle.get("scheme", "RSA").strip().upper()

        # RSA mock
        if scheme == "RSA":
            raw = base64.b64decode(
                encrypted_bundle["ciphertext_b64"]
            )

            prefix = b"[MOCK-HYBRID]"

            return (
                raw[len(prefix):]
                if raw.startswith(prefix)
                else raw
            )

        
        if scheme != "ECC":
            raise ValueError(f"Unsupported hybrid scheme: {scheme}")

        
        wrapped_bundle = {
            "ephemeral_public_pem": encrypted_bundle[
                "ephemeral_public_pem"
            ],
            "salt": base64.b64decode(
                encrypted_bundle["salt_b64"],
                validate=True,
            ),
            "nonce": base64.b64decode(
                encrypted_bundle["wrap_nonce_b64"],
                validate=True,
            ),
            "wrapped_key": base64.b64decode(
                encrypted_bundle["wrapped_key_b64"],
                validate=True,
            ),
        }

        
        aes_key = self.unwrap_aes_key_ecc(
            wrapped_bundle,
            recipient_priv,
        )

        
        ciphertext = base64.b64decode(
            encrypted_bundle["ciphertext_b64"],
            validate=True,
        )

        data_nonce = base64.b64decode(
            encrypted_bundle["nonce_b64"],
            validate=True,
        )

        aad = b"SecureFileVault-HYBRID-AES-GCM-v1"

        try:
            plaintext = AESGCM(aes_key).decrypt(
                data_nonce,
                ciphertext,
                aad,
            )
        except InvalidTag as exc:
            raise ValueError(
                "Hybrid decryption failed: authentication failed."
            ) from exc

        return plaintext

         

    def hybrid_encrypt_file(
        self,
        input_path: str,
        output_path: str,
        recipient_pub: Any,
        scheme: str = "RSA",
    ) -> dict[str, Any]:
        """Encrypt a file using hybrid encryption."""

       
        plaintext = Path(input_path).read_bytes()

        # 2. Encrypt file content
        bundle = self.hybrid_encrypt_bytes(
            plaintext,
            recipient_pub,
            scheme=scheme,
        )

        ciphertext = base64.b64decode(
            bundle["ciphertext_b64"],
            validate=True,
        )

       
        Path(output_path).write_bytes(ciphertext)

        
        metadata = {
            key: value
            for key, value in bundle.items()
            if key != "ciphertext_b64"
        }

        return metadata

        

    def hybrid_decrypt_file(
        self,
        input_path: str,
        output_path: str,
        recipient_priv: Any,
        metadata: dict[str, Any],
    ) -> None:
        """Decrypt a file using hybrid encryption."""

       
        ciphertext = Path(input_path).read_bytes()

        
        bundle = dict(metadata)

        bundle["ciphertext_b64"] = base64.b64encode(
            ciphertext
        ).decode("ascii")

        
        plaintext = self.hybrid_decrypt_bytes(
            bundle,
            recipient_priv,
        )

        Path(output_path).write_bytes(plaintext)
        

    def benchmark_rsa_vs_ecc(self, iterations: int = 5) -> list[dict[str, Any]]:
        """Return static 5-column mock RSA vs ECC benchmark rows for UI tables."""
        # TODO: [Cau 2 - Thanh vien 2] tu cai dat thuat toan that tai day
        # [chờ mem01]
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
