
from __future__ import annotations

import hashlib
import re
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


# ECC-01, ECC-02, ECC-03
@pytest.mark.parametrize(
    "curve",
    ["SECP256R1", "SECP384R1", "SECP521R1"],
)
def test_generate_ecc_keypair_supported_curves(
    ecc_service: ECCHybridService,
    curve: str,
) -> None:
    """Verify ECC key generation for P-256, P-384 and P-521."""

    result = ecc_service.generate_ecc_keypair(curve)

    assert result["algorithm"] == "ECC"
    assert result["curve"] == curve
    assert result["is_mock"] is False

    assert result["public_key_pem"]
    assert result["private_key_pem"]


# ECC-04
@pytest.mark.parametrize(
    "curve",
    ["SECP256R1", "SECP384R1", "SECP521R1"],
)
def test_public_key_pem_is_valid_ecc_key(
    ecc_service: ECCHybridService,
    curve: str,
) -> None:
    """Verify public PEM can be loaded as a real ECC public key."""

    result = ecc_service.generate_ecc_keypair(curve)

    public_key = serialization.load_pem_public_key(
        result["public_key_pem"].encode("utf-8")
    )

    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    assert public_key.curve.name == {
        "SECP256R1": "secp256r1",
        "SECP384R1": "secp384r1",
        "SECP521R1": "secp521r1",
    }[curve]


# ECC-05
@pytest.mark.parametrize(
    "curve",
    ["SECP256R1", "SECP384R1", "SECP521R1"],
)
def test_private_key_pem_is_valid_ecc_key(
    ecc_service: ECCHybridService,
    curve: str,
) -> None:
    """Verify private PEM can be loaded as a real ECC private key."""

    result = ecc_service.generate_ecc_keypair(curve)

    private_key = serialization.load_pem_private_key(
        result["private_key_pem"].encode("utf-8"),
        password=None,
    )

    assert isinstance(private_key, ec.EllipticCurvePrivateKey)
    assert private_key.curve.name == {
        "SECP256R1": "secp256r1",
        "SECP384R1": "secp384r1",
        "SECP521R1": "secp521r1",
    }[curve]


# ECC-06
def test_ecc_fingerprint_is_valid_sha256(
    ecc_service: ECCHybridService,
) -> None:
    """Verify fingerprint format and independently recalculate SHA-256."""

    result = ecc_service.generate_ecc_keypair("SECP256R1")

    public_pem = result["public_key_pem"]
    fingerprint = result["fingerprint"]

    digest = hashlib.sha256(
        public_pem.strip().encode("utf-8")
    ).hexdigest().upper()

    expected_fingerprint = ":".join(
        digest[i:i + 2]
        for i in range(0, len(digest), 2)
    )

    assert fingerprint == expected_fingerprint
    assert len(fingerprint.split(":")) == 32
    assert re.fullmatch(r"(?:[0-9A-F]{2}:){31}[0-9A-F]{2}", fingerprint)


# ECC-07
def test_two_generated_keypairs_are_different(
    ecc_service: ECCHybridService,
) -> None:
    """Verify two generated ECC keypairs are not identical."""

    keypair_a = ecc_service.generate_ecc_keypair("SECP256R1")
    keypair_b = ecc_service.generate_ecc_keypair("SECP256R1")

    assert keypair_a["public_key_pem"] != keypair_b["public_key_pem"]
    assert keypair_a["private_key_pem"] != keypair_b["private_key_pem"]


# ECC-08
def test_generate_ecc_keypair_rejects_invalid_curve(
    ecc_service: ECCHybridService,
) -> None:
    """Verify unsupported ECC curve raises ValueError."""

    with pytest.raises(ValueError):
        ecc_service.generate_ecc_keypair("INVALID_CURVE")

# python -m pytest tests/test_ecc_key_generation.py -v