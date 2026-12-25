
from __future__ import annotations

import secrets
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from backend.services.ecc_hybrid_service import ECCHybridService


@pytest.fixture
def ecc_service() -> ECCHybridService:
    return ECCHybridService()


@pytest.fixture
def recipient_keypair(ecc_service: ECCHybridService) -> dict:
    return ecc_service.generate_ecc_keypair("SECP256R1")


@pytest.fixture
def aes_key() -> bytes:
    return secrets.token_bytes(32)


@pytest.fixture
def wrapped_bundle(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    aes_key: bytes,
) -> dict:
    return ecc_service.wrap_aes_key_ecc(
        aes_key,
        recipient_keypair["public_key_pem"],
    )


# ECC-24
def test_wrap_aes_256_key(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    aes_key: bytes,
) -> None:
    """Verify a 32-byte AES key can be wrapped using ECC."""

    bundle = ecc_service.wrap_aes_key_ecc(
        aes_key,
        recipient_keypair["public_key_pem"],
    )

    assert isinstance(bundle, dict)
    assert bundle["is_mock"] is False
    assert bundle["wrapped_key"]
    assert bundle["ephemeral_public_pem"]


# ECC-25
def test_unwrap_recovers_original_aes_key(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    aes_key: bytes,
    wrapped_bundle: dict,
) -> None:
    """Verify unwrapping recovers the exact original AES key."""

    recovered_key = ecc_service.unwrap_aes_key_ecc(
        wrapped_bundle,
        recipient_keypair["private_key_pem"],
    )

    assert recovered_key == aes_key
    assert len(recovered_key) == 32


# ECC-26
def test_ephemeral_public_key_is_valid_pem(
    wrapped_bundle: dict,
) -> None:
    """Verify ephemeral public key is a valid ECC public key."""

    pem = wrapped_bundle["ephemeral_public_pem"]

    if isinstance(pem, str):
        pem = pem.encode("utf-8")

    public_key = serialization.load_pem_public_key(pem)

    assert isinstance(public_key, ec.EllipticCurvePublicKey)


# ECC-27
def test_wrapping_salt_has_16_bytes(
    wrapped_bundle: dict,
) -> None:
    """Verify wrapping salt has the expected length."""

    salt = wrapped_bundle["salt"]

    assert isinstance(salt, bytes)
    assert len(salt) == 16


# ECC-28
def test_wrapping_nonce_has_12_bytes(
    wrapped_bundle: dict,
) -> None:
    """Verify AES-GCM wrapping nonce has the expected length."""

    nonce = wrapped_bundle["nonce"]

    assert isinstance(nonce, bytes)
    assert len(nonce) == 12


# ECC-29
def test_wrapped_key_has_48_bytes(
    wrapped_bundle: dict,
) -> None:
    """Verify wrapped 32-byte AES key includes a 16-byte GCM tag."""

    wrapped_key = wrapped_bundle["wrapped_key"]

    assert isinstance(wrapped_key, bytes)
    assert len(wrapped_key) == 48


# ECC-30
def test_unwrap_rejects_wrong_private_key(
    ecc_service: ECCHybridService,
    wrapped_bundle: dict,
) -> None:
    """Verify another recipient's private key cannot unwrap the AES key."""

    another_keypair = ecc_service.generate_ecc_keypair("SECP256R1")

    with pytest.raises(Exception):
        ecc_service.unwrap_aes_key_ecc(
            wrapped_bundle,
            another_keypair["private_key_pem"],
        )


# ECC-31
def test_unwrap_rejects_tampered_wrapped_key(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    wrapped_bundle: dict,
) -> None:
    """Verify tampered wrapped ciphertext is rejected."""

    tampered_bundle = dict(wrapped_bundle)
    tampered = bytearray(tampered_bundle["wrapped_key"])
    tampered[0] ^= 0x01
    tampered_bundle["wrapped_key"] = bytes(tampered)

    with pytest.raises(Exception):
        ecc_service.unwrap_aes_key_ecc(
            tampered_bundle,
            recipient_keypair["private_key_pem"],
        )


# ECC-32
def test_unwrap_rejects_tampered_nonce(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    wrapped_bundle: dict,
) -> None:
    """Verify tampered AES-GCM nonce is rejected."""

    tampered_bundle = dict(wrapped_bundle)
    tampered = bytearray(tampered_bundle["nonce"])
    tampered[0] ^= 0x01
    tampered_bundle["nonce"] = bytes(tampered)

    with pytest.raises(Exception):
        ecc_service.unwrap_aes_key_ecc(
            tampered_bundle,
            recipient_keypair["private_key_pem"],
        )


# ECC-33
def test_unwrap_rejects_tampered_salt(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    wrapped_bundle: dict,
) -> None:
    """Verify tampered HKDF salt causes unwrap failure."""

    tampered_bundle = dict(wrapped_bundle)
    tampered = bytearray(tampered_bundle["salt"])
    tampered[0] ^= 0x01
    tampered_bundle["salt"] = bytes(tampered)

    with pytest.raises(Exception):
        ecc_service.unwrap_aes_key_ecc(
            tampered_bundle,
            recipient_keypair["private_key_pem"],
        )


# ECC-34
@pytest.mark.parametrize("key_size", [0, 16, 24, 31, 33, 64])
def test_wrap_rejects_invalid_aes_key_length(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    key_size: int,
) -> None:
    """Verify wrapping rejects AES keys that are not 32 bytes."""

    invalid_key = secrets.token_bytes(key_size)

    with pytest.raises(ValueError):
        ecc_service.wrap_aes_key_ecc(
            invalid_key,
            recipient_keypair["public_key_pem"],
        )

# python -m pytest tests/test_ecc_key_wrapping.py -v