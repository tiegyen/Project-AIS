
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
def recipient_keypair(ecc_service: ECCHybridService) -> dict:
    return ecc_service.generate_ecc_keypair("SECP256R1")


def encrypt_and_decrypt_file(
    service: ECCHybridService,
    original_path: Path,
    encrypted_path: Path,
    recovered_path: Path,
    recipient_keypair: dict,
) -> dict:
    """Encrypt a file and decrypt it using the matching ECC keypair."""

    metadata = service.hybrid_encrypt_file(
        str(original_path),
        str(encrypted_path),
        recipient_keypair["public_key_pem"],
        scheme="ECC",
    )

    service.hybrid_decrypt_file(
        str(encrypted_path),
        str(recovered_path),
        recipient_keypair["private_key_pem"],
        metadata,
    )

    return metadata


# ECC-48
def test_encrypt_text_file(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    tmp_path: Path,
) -> None:
    """Verify text file is encrypted successfully."""

    original = tmp_path / "original.txt"
    encrypted = tmp_path / "encrypted.bin"
    recovered = tmp_path / "recovered.txt"

    original_data = (
        "Secure File Vault - ECC Hybrid File Test"
    ).encode("utf-8")

    original.write_bytes(original_data)

    metadata = encrypt_and_decrypt_file(
        ecc_service,
        original,
        encrypted,
        recovered,
        recipient_keypair,
    )

    assert encrypted.exists()
    assert recovered.exists()
    assert metadata["scheme"] == "ECC"
    assert encrypted.read_bytes() != original_data
    assert recovered.read_bytes() == original_data


# ECC-49
def test_decrypt_text_file_recovers_original_content(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    tmp_path: Path,
) -> None:
    """Verify recovered text file matches the original file."""

    original = tmp_path / "original.txt"
    encrypted = tmp_path / "encrypted.bin"
    recovered = tmp_path / "recovered.txt"

    original_data = b"Hello ECC Hybrid File Encryption!"
    original.write_bytes(original_data)

    encrypt_and_decrypt_file(
        ecc_service,
        original,
        encrypted,
        recovered,
        recipient_keypair,
    )

    assert recovered.read_bytes() == original.read_bytes()


# ECC-50 and ECC-51
def test_encrypt_decrypt_binary_file(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    tmp_path: Path,
) -> None:
    """Verify arbitrary binary file is recovered byte-for-byte."""

    original = tmp_path / "original.bin"
    encrypted = tmp_path / "encrypted.bin"
    recovered = tmp_path / "recovered.bin"

    original_data = bytes(range(256)) * 100
    original.write_bytes(original_data)

    encrypt_and_decrypt_file(
        ecc_service,
        original,
        encrypted,
        recovered,
        recipient_keypair,
    )

    assert encrypted.exists()
    assert recovered.exists()
    assert recovered.read_bytes() == original_data


# ECC-52
def test_encrypt_decrypt_large_file(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    tmp_path: Path,
) -> None:
    """Verify a larger file can be encrypted and recovered."""

    original = tmp_path / "large_original.bin"
    encrypted = tmp_path / "large_encrypted.bin"
    recovered = tmp_path / "large_recovered.bin"

    # 5 MB test data
    original_data = b"ECC-HYBRID-TEST-" * 327680
    original.write_bytes(original_data)

    encrypt_and_decrypt_file(
        ecc_service,
        original,
        encrypted,
        recovered,
        recipient_keypair,
    )

    assert encrypted.exists()
    assert recovered.exists()
    assert recovered.stat().st_size == original.stat().st_size
    assert recovered.read_bytes() == original_data


# ECC-53
def test_decrypt_file_rejects_tampered_metadata(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    tmp_path: Path,
) -> None:
    """Verify modified metadata causes file decryption to fail."""

    original = tmp_path / "original.txt"
    encrypted = tmp_path / "encrypted.bin"
    recovered = tmp_path / "recovered.txt"

    original.write_bytes(b"Metadata tampering test")

    metadata = ecc_service.hybrid_encrypt_file(
        str(original),
        str(encrypted),
        recipient_keypair["public_key_pem"],
        scheme="ECC",
    )

    tampered_metadata = dict(metadata)

    # Change the data nonce
    nonce = bytearray(
        __import__("base64").b64decode(
            tampered_metadata["nonce_b64"]
        )
    )
    nonce[0] ^= 0x01

    tampered_metadata["nonce_b64"] = (
        __import__("base64").b64encode(
            bytes(nonce)
        ).decode("ascii")
    )

    with pytest.raises(Exception):
        ecc_service.hybrid_decrypt_file(
            str(encrypted),
            str(recovered),
            recipient_keypair["private_key_pem"],
            tampered_metadata,
        )


# ECC-54
def test_encrypt_file_rejects_missing_input(
    ecc_service: ECCHybridService,
    recipient_keypair: dict,
    tmp_path: Path,
) -> None:
    """Verify missing input file is rejected."""

    missing_file = tmp_path / "does_not_exist.txt"
    encrypted = tmp_path / "encrypted.bin"

    with pytest.raises(FileNotFoundError):
        ecc_service.hybrid_encrypt_file(
            str(missing_file),
            str(encrypted),
            recipient_keypair["public_key_pem"],
            scheme="ECC",
        )

# python -m pytest tests/test_ecc_hybrid_file.py -v