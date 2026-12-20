
from __future__ import annotations

import base64
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.services.ecc_hybrid_service import ECCHybridService


@pytest.fixture
def ecc_service() -> ECCHybridService:
    return ECCHybridService()


@pytest.fixture
def recipient_keypair(ecc_service: ECCHybridService) -> dict:
    return ecc_service.generate_ecc_keypair("SECP256R1")


@pytest.fixture
def plaintext() -> bytes:
    return b"Secure File Vault - ECC Hybrid Encryption Test"


@pytest.fixture
def encrypted_bundle(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    plaintext: bytes,
) -> dict:
    return ecc_service.hybrid_encrypt_bytes(
        plaintext,
        recipient_keypair["public_key_pem"],
        scheme="ECC",
    )


# ECC-35
def test_hybrid_encrypt_bytes_creates_bundle(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    plaintext: bytes,
) -> None:
    """Verify ECC Hybrid encryption creates an encrypted bundle."""

    bundle = ecc_service.hybrid_encrypt_bytes(
        plaintext,
        recipient_keypair["public_key_pem"],
        scheme="ECC",
    )

    assert isinstance(bundle, dict)
    assert bundle["scheme"] == "ECC"
    assert bundle["ciphertext_b64"]
    assert bundle["nonce_b64"]
    assert bundle["wrapped_key_b64"]


# ECC-36
def test_hybrid_decrypt_recovers_original_plaintext(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    plaintext: bytes,
    encrypted_bundle: dict,
) -> None:
    """Verify decrypted data exactly matches original plaintext."""

    recovered = ecc_service.hybrid_decrypt_bytes(
        encrypted_bundle,
        recipient_keypair["private_key_pem"],
    )

    assert recovered == plaintext


# ECC-37
def test_hybrid_bundle_is_not_mock(
    encrypted_bundle: dict,
) -> None:
    """Verify ECC Hybrid bundle uses real cryptography."""

    assert encrypted_bundle["is_mock"] is False


# ECC-38
def test_encrypting_same_plaintext_produces_different_ciphertext(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    plaintext: bytes,
) -> None:
    """Verify independent encryption operations produce different ciphertext."""

    bundle_a = ecc_service.hybrid_encrypt_bytes(
        plaintext,
        recipient_keypair["public_key_pem"],
        scheme="ECC",
    )

    bundle_b = ecc_service.hybrid_encrypt_bytes(
        plaintext,
        recipient_keypair["public_key_pem"],
        scheme="ECC",
    )

    assert bundle_a["ciphertext_b64"] != bundle_b["ciphertext_b64"]


# ECC-39
def test_encrypting_same_plaintext_produces_different_nonce(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    plaintext: bytes,
) -> None:
    """Verify each encryption operation generates a fresh data nonce."""

    bundle_a = ecc_service.hybrid_encrypt_bytes(
        plaintext,
        recipient_keypair["public_key_pem"],
        scheme="ECC",
    )

    bundle_b = ecc_service.hybrid_encrypt_bytes(
        plaintext,
        recipient_keypair["public_key_pem"],
        scheme="ECC",
    )

    assert bundle_a["nonce_b64"] != bundle_b["nonce_b64"]


# ECC-40
def test_hybrid_bundle_contains_required_fields(
    encrypted_bundle: dict,
) -> None:
    """Verify encrypted bundle contains all required ECC fields."""

    required_fields = {
        "scheme",
        "is_mock",
        "nonce_b64",
        "ciphertext_b64",
        "wrapped_key_b64",
        "ephemeral_public_pem",
        "salt_b64",
        "wrap_nonce_b64",
    }

    assert required_fields.issubset(encrypted_bundle.keys())


# ECC-41
def test_decrypt_rejects_tampered_ciphertext(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    encrypted_bundle: dict,
) -> None:
    """Verify AES-GCM rejects modified data ciphertext."""

    tampered_bundle = dict(encrypted_bundle)

    ciphertext = bytearray(
        base64.b64decode(tampered_bundle["ciphertext_b64"])
    )
    ciphertext[0] ^= 0x01

    tampered_bundle["ciphertext_b64"] = base64.b64encode(
        bytes(ciphertext)
    ).decode("ascii")

    with pytest.raises(Exception):
        ecc_service.hybrid_decrypt_bytes(
            tampered_bundle,
            recipient_keypair["private_key_pem"],
        )


# ECC-42
def test_decrypt_rejects_tampered_data_nonce(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    encrypted_bundle: dict,
) -> None:
    """Verify AES-GCM rejects modified data nonce."""

    tampered_bundle = dict(encrypted_bundle)

    nonce = bytearray(
        base64.b64decode(tampered_bundle["nonce_b64"])
    )
    nonce[0] ^= 0x01

    tampered_bundle["nonce_b64"] = base64.b64encode(
        bytes(nonce)
    ).decode("ascii")

    with pytest.raises(Exception):
        ecc_service.hybrid_decrypt_bytes(
            tampered_bundle,
            recipient_keypair["private_key_pem"],
        )


# ECC-43
def test_decrypt_rejects_tampered_ephemeral_public_key(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    encrypted_bundle: dict,
) -> None:
    """Verify modified ephemeral public key is rejected."""

    tampered_bundle = dict(encrypted_bundle)

    pem = tampered_bundle["ephemeral_public_pem"]

    if isinstance(pem, bytes):
        pem = pem.decode("utf-8")

    tampered_bundle["ephemeral_public_pem"] = (
        pem.replace("PUBLIC KEY", "INVALID KEY", 1)
    )

    with pytest.raises(Exception):
        ecc_service.hybrid_decrypt_bytes(
            tampered_bundle,
            recipient_keypair["private_key_pem"],
        )


# ECC-44
def test_decrypt_rejects_wrong_private_key(
    ecc_service: ECCHybridService,
    encrypted_bundle: dict,
) -> None:
    """Verify another recipient's private key cannot decrypt the bundle."""

    another_keypair = ecc_service.generate_ecc_keypair("SECP256R1")

    with pytest.raises(Exception):
        ecc_service.hybrid_decrypt_bytes(
            encrypted_bundle,
            another_keypair["private_key_pem"],
        )


# ECC-45
def test_hybrid_encrypt_decrypt_empty_plaintext(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
) -> None:
    """Verify empty plaintext can be encrypted and decrypted."""

    original = b""

    bundle = ecc_service.hybrid_encrypt_bytes(
        original,
        recipient_keypair["public_key_pem"],
        scheme="ECC",
    )

    recovered = ecc_service.hybrid_decrypt_bytes(
        bundle,
        recipient_keypair["private_key_pem"],
    )

    assert recovered == original


# ECC-46
def test_hybrid_encrypt_decrypt_binary_plaintext(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
) -> None:
    """Verify arbitrary binary plaintext is recovered exactly."""

    original = bytes([
        0x00, 0xFF, 0x80, 0x01,
        0xFE, 0x7F, 0x00, 0xAA,
    ])

    bundle = ecc_service.hybrid_encrypt_bytes(
        original,
        recipient_keypair["public_key_pem"],
        scheme="ECC",
    )

    recovered = ecc_service.hybrid_decrypt_bytes(
        bundle,
        recipient_keypair["private_key_pem"],
    )

    assert recovered == original


# ECC-47
def test_hybrid_rejects_unsupported_scheme(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    plaintext: bytes,
) -> None:
    """Verify unsupported hybrid scheme raises ValueError."""

    with pytest.raises(ValueError):
        ecc_service.hybrid_encrypt_bytes(
            plaintext,
            recipient_keypair["public_key_pem"],
            scheme="INVALID",
        )

# python -m pytest tests/test_ecc_hybrid_bytes.py -v