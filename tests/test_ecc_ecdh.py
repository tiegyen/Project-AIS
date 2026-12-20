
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
def alice_keypair(ecc_service: ECCHybridService) -> dict:
    return ecc_service.generate_ecc_keypair("SECP256R1")


@pytest.fixture
def bob_keypair(ecc_service: ECCHybridService) -> dict:
    return ecc_service.generate_ecc_keypair("SECP256R1")


# ECC-16
def test_alice_can_derive_shared_key(
    ecc_service: ECCHybridService,
    alice_keypair: dict,
    bob_keypair: dict,
) -> None:
    """Verify Alice can derive a 32-byte shared key."""

    shared_key = ecc_service.ecdh_derive_shared_key(
        alice_keypair["private_key_pem"],
        bob_keypair["public_key_pem"],
    )

    assert isinstance(shared_key, bytes)
    assert len(shared_key) == 32


# ECC-17
def test_bob_can_derive_shared_key(
    ecc_service: ECCHybridService,
    alice_keypair: dict,
    bob_keypair: dict,
) -> None:
    """Verify Bob can derive a 32-byte shared key."""

    shared_key = ecc_service.ecdh_derive_shared_key(
        bob_keypair["private_key_pem"],
        alice_keypair["public_key_pem"],
    )

    assert isinstance(shared_key, bytes)
    assert len(shared_key) == 32


# ECC-18
def test_both_parties_derive_same_shared_key(
    ecc_service: ECCHybridService,
    alice_keypair: dict,
    bob_keypair: dict,
) -> None:
    """Verify Alice and Bob derive identical shared keys."""

    alice_shared = ecc_service.ecdh_derive_shared_key(
        alice_keypair["private_key_pem"],
        bob_keypair["public_key_pem"],
    )

    bob_shared = ecc_service.ecdh_derive_shared_key(
        bob_keypair["private_key_pem"],
        alice_keypair["public_key_pem"],
    )

    assert alice_shared == bob_shared


# ECC-19
def test_ecdh_rejects_different_curves(
    ecc_service: ECCHybridService,
) -> None:
    """Verify ECDH rejects keys using different curves."""

    alice = ecc_service.generate_ecc_keypair("SECP256R1")
    bob = ecc_service.generate_ecc_keypair("SECP384R1")

    with pytest.raises(ValueError):
        ecc_service.ecdh_derive_shared_key(
            alice["private_key_pem"],
            bob["public_key_pem"],
        )


# ECC-20
def test_ecdh_rejects_invalid_private_key(
    ecc_service: ECCHybridService,
    bob_keypair: dict,
) -> None:
    """Verify invalid private PEM is rejected."""

    with pytest.raises(Exception):
        ecc_service.ecdh_derive_shared_key(
            "INVALID PRIVATE KEY",
            bob_keypair["public_key_pem"],
        )


# ECC-21
def test_ecdh_rejects_invalid_public_key(
    ecc_service: ECCHybridService,
    alice_keypair: dict,
) -> None:
    """Verify invalid public PEM is rejected."""

    with pytest.raises(Exception):
        ecc_service.ecdh_derive_shared_key(
            alice_keypair["private_key_pem"],
            "INVALID PUBLIC KEY",
        )


# ECC-22
def test_ecdh_same_salt_produces_same_key(
    ecc_service: ECCHybridService,
    alice_keypair: dict,
    bob_keypair: dict,
) -> None:
    """Verify both parties derive the same key using the same salt."""

    salt = b"shared-test-salt"

    alice_shared = ecc_service.ecdh_derive_shared_key(
        alice_keypair["private_key_pem"],
        bob_keypair["public_key_pem"],
        salt=salt,
    )

    bob_shared = ecc_service.ecdh_derive_shared_key(
        bob_keypair["private_key_pem"],
        alice_keypair["public_key_pem"],
        salt=salt,
    )

    assert alice_shared == bob_shared


# ECC-23
def test_ecdh_different_salt_produces_different_key(
    ecc_service: ECCHybridService,
    alice_keypair: dict,
    bob_keypair: dict,
) -> None:
    """Verify different salts produce different derived keys."""

    alice_shared = ecc_service.ecdh_derive_shared_key(
        alice_keypair["private_key_pem"],
        bob_keypair["public_key_pem"],
        salt=b"salt-A",
    )

    bob_shared = ecc_service.ecdh_derive_shared_key(
        bob_keypair["private_key_pem"],
        alice_keypair["public_key_pem"],
        salt=b"salt-B",
    )

    assert alice_shared != bob_shared

# python -m pytest tests/test_ecc_ecdh.py -v