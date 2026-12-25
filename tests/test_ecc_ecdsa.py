
from __future__ import annotations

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
def ecc_keypair(ecc_service: ECCHybridService) -> dict:
    return ecc_service.generate_ecc_keypair("SECP256R1")


# ECC-09
def test_ecdsa_sign_generates_real_signature(
    ecc_service: ECCHybridService,
    ecc_keypair: dict,
) -> None:
    """Verify ECDSA generates a non-empty real signature."""

    data = b"Secure File Vault - ECDSA Test"

    signature = ecc_service.ecdsa_sign(
        data,
        ecc_keypair["private_key_pem"],
    )

    assert isinstance(signature, bytes)
    assert len(signature) > 0
    assert not signature.startswith(b"[MOCK-ECC-SIG]")


# ECC-10
def test_ecdsa_verify_valid_signature(
    ecc_service: ECCHybridService,
    ecc_keypair: dict,
) -> None:
    """Verify a valid ECDSA signature."""

    data = b"Secure File Vault - ECDSA Test"

    signature = ecc_service.ecdsa_sign(
        data,
        ecc_keypair["private_key_pem"],
    )

    result = ecc_service.ecdsa_verify(
        data,
        signature,
        ecc_keypair["public_key_pem"],
    )

    assert result is True


# ECC-11
def test_ecdsa_verify_modified_data_returns_false(
    ecc_service: ECCHybridService,
    ecc_keypair: dict,
) -> None:
    """Verify modified data is rejected."""

    original_data = b"Original message"
    modified_data = b"Modified message"

    signature = ecc_service.ecdsa_sign(
        original_data,
        ecc_keypair["private_key_pem"],
    )

    result = ecc_service.ecdsa_verify(
        modified_data,
        signature,
        ecc_keypair["public_key_pem"],
    )

    assert result is False


# ECC-12
def test_ecdsa_verify_modified_signature_returns_false(
    ecc_service: ECCHybridService,
    ecc_keypair: dict,
) -> None:
    """Verify a tampered signature is rejected."""

    data = b"Secure File Vault"

    signature = ecc_service.ecdsa_sign(
        data,
        ecc_keypair["private_key_pem"],
    )

    tampered_signature = bytearray(signature)
    tampered_signature[-1] ^= 0x01

    result = ecc_service.ecdsa_verify(
        data,
        bytes(tampered_signature),
        ecc_keypair["public_key_pem"],
    )

    assert result is False


# ECC-13
def test_ecdsa_verify_wrong_public_key_returns_false(
    ecc_service: ECCHybridService,
    ecc_keypair: dict,
) -> None:
    """Verify signature using another public key is rejected."""

    another_keypair = ecc_service.generate_ecc_keypair("SECP256R1")

    data = b"Secure File Vault"

    signature = ecc_service.ecdsa_sign(
        data,
        ecc_keypair["private_key_pem"],
    )

    result = ecc_service.ecdsa_verify(
        data,
        signature,
        another_keypair["public_key_pem"],
    )

    assert result is False


# ECC-14
def test_ecdsa_sign_and_verify_empty_data(
    ecc_service: ECCHybridService,
    ecc_keypair: dict,
) -> None:
    """Verify ECDSA supports empty byte data."""

    data = b""

    signature = ecc_service.ecdsa_sign(
        data,
        ecc_keypair["private_key_pem"],
    )

    result = ecc_service.ecdsa_verify(
        data,
        signature,
        ecc_keypair["public_key_pem"],
    )

    assert isinstance(signature, bytes)
    assert result is True


# ECC-15
def test_ecdsa_sign_and_verify_binary_data(
    ecc_service: ECCHybridService,
    ecc_keypair: dict,
) -> None:
    """Verify ECDSA supports arbitrary binary data."""

    data = bytes([0x00, 0xFF, 0x80, 0x01, 0xFE])

    signature = ecc_service.ecdsa_sign(
        data,
        ecc_keypair["private_key_pem"],
    )

    result = ecc_service.ecdsa_verify(
        data,
        signature,
        ecc_keypair["public_key_pem"],
    )

    assert isinstance(signature, bytes)
    assert result is True
    
# python -m pytest tests/test_ecc_ecdsa.py -v