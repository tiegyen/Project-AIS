
from __future__ import annotations

import base64

import pytest


@pytest.fixture
def ecc_keypair(client, auth_headers):
    """Generate a real ECC keypair through the REST API."""

    headers = auth_headers("user1", "User@123")

    response = client.post(
        "/api/crypto/keys",
        headers=headers,
        json={
            "algorithm": "ECC",
            "curve": "SECP256R1",
        },
    )

    assert response.status_code == 201, response.get_json()

    return response.get_json()["data"]


# API-01
def test_api_generate_ecc_keypair(client, auth_headers):
    """Verify API generates and returns an ECC keypair."""

    headers = auth_headers("user1", "User@123")

    response = client.post(
        "/api/crypto/keys",
        headers=headers,
        json={
            "algorithm": "ECC",
            "curve": "SECP256R1",
        },
    )

    assert response.status_code == 201

    data = response.get_json()["data"]

    assert data["algorithm"] == "ECC"
    assert data["public_key_pem"]
    assert data["private_key_pem"]
    assert data["fingerprint"]


# API-02
def test_api_rejects_invalid_ecc_curve(client, auth_headers):
    """Verify API rejects unsupported ECC curves."""

    headers = auth_headers("user1", "User@123")

    response = client.post(
        "/api/crypto/keys",
        headers=headers,
        json={
            "algorithm": "ECC",
            "curve": "INVALID_CURVE",
        },
    )

    assert response.status_code == 400


# API-03
def test_api_ecdsa_sign(client, auth_headers, ecc_keypair):
    """Verify API signs payload using ECC private key."""

    headers = auth_headers("user1", "User@123")

    response = client.post(
        "/api/crypto/sign",
        headers=headers,
        json={
            "algorithm": "ECC",
            "private_key_pem": ecc_keypair["private_key_pem"],
            "data": "Signed via ECC REST API",
        },
    )

    assert response.status_code == 200

    data = response.get_json()["data"]

    assert data["algorithm"] == "ECC"
    assert data["signature_b64"]
    assert data["digest_sha256"]


# API-04
def test_api_ecdsa_verify_valid_signature(
    client,
    auth_headers,
    ecc_keypair,
):
    """Verify API accepts a valid ECC signature."""

    headers = auth_headers("user1", "User@123")
    message = "Verify valid ECC signature"

    sign_response = client.post(
        "/api/crypto/sign",
        headers=headers,
        json={
            "algorithm": "ECC",
            "private_key_pem": ecc_keypair["private_key_pem"],
            "data": message,
        },
    )

    assert sign_response.status_code == 200

    signature = sign_response.get_json()["data"]["signature_b64"]

    verify_response = client.post(
        "/api/crypto/verify",
        headers=headers,
        json={
            "algorithm": "ECC",
            "public_key_pem": ecc_keypair["public_key_pem"],
            "data": message,
            "signature_b64": signature,
        },
    )

    assert verify_response.status_code == 200
    assert verify_response.get_json()["data"]["valid"] is True


# API-05
def test_api_ecdsa_verify_invalid_signature(
    client,
    auth_headers,
    ecc_keypair,
):
    """Verify API rejects a signature when the message is modified."""

    headers = auth_headers("user1", "User@123")

    sign_response = client.post(
        "/api/crypto/sign",
        headers=headers,
        json={
            "algorithm": "ECC",
            "private_key_pem": ecc_keypair["private_key_pem"],
            "data": "Original message",
        },
    )

    signature = sign_response.get_json()["data"]["signature_b64"]

    verify_response = client.post(
        "/api/crypto/verify",
        headers=headers,
        json={
            "algorithm": "ECC",
            "public_key_pem": ecc_keypair["public_key_pem"],
            "data": "Modified message",
            "signature_b64": signature,
        },
    )

    assert verify_response.status_code == 200
    assert verify_response.get_json()["data"]["valid"] is False


# API-06
def test_api_ecc_hybrid_encrypt_decrypt(
    client,
    auth_headers,
    ecc_keypair,
):
    """Verify ECC Hybrid encryption and decryption through REST API."""

    headers = auth_headers("user1", "User@123")
    original = "Secure File Vault - API Integration Test"

    encrypt_response = client.post(
        "/api/crypto/hybrid/encrypt",
        headers=headers,
        json={
            "scheme": "ECC",
            "recipient_public_key_pem": ecc_keypair["public_key_pem"],
            "plaintext": original,
        },
    )

    assert encrypt_response.status_code == 200

    encrypt_data = encrypt_response.get_json()["data"]
    bundle = encrypt_data["encrypted_bundle"]

    assert bundle["scheme"] == "ECC"
    assert bundle["is_mock"] is False
    assert bundle["ciphertext_b64"]

    decrypt_response = client.post(
        "/api/crypto/hybrid/decrypt",
        headers=headers,
        json={
            "private_key_pem": ecc_keypair["private_key_pem"],
            "encrypted_bundle": bundle,
        },
    )

    assert decrypt_response.status_code == 200

    decrypt_data = decrypt_response.get_json()["data"]

    assert decrypt_data["plaintext"] == original
    assert base64.b64decode(
        decrypt_data["plaintext_b64"]
    ) == original.encode("utf-8")


# API-07
def test_api_hybrid_decrypt_rejects_missing_private_key(
    client,
    auth_headers,
    ecc_keypair,
):
    """Verify decrypt API requires a private key."""

    headers = auth_headers("user1", "User@123")

    encrypt_response = client.post(
        "/api/crypto/hybrid/encrypt",
        headers=headers,
        json={
            "scheme": "ECC",
            "recipient_public_key_pem": ecc_keypair["public_key_pem"],
            "plaintext": "Private key required",
        },
    )

    bundle = encrypt_response.get_json()["data"]["encrypted_bundle"]

    response = client.post(
        "/api/crypto/hybrid/decrypt",
        headers=headers,
        json={
            "encrypted_bundle": bundle,
        },
    )

    assert response.status_code == 400


# API-08
def test_api_hybrid_encrypt_rejects_missing_plaintext(
    client,
    auth_headers,
    ecc_keypair,
):
    """Verify encrypt API requires plaintext."""

    headers = auth_headers("user1", "User@123")

    response = client.post(
        "/api/crypto/hybrid/encrypt",
        headers=headers,
        json={
            "scheme": "ECC",
            "recipient_public_key_pem": ecc_keypair["public_key_pem"],
        },
    )

    assert response.status_code == 400


# API-09
def test_api_hybrid_encrypt_rejects_missing_public_key(
    client,
    auth_headers,
):
    """Verify encrypt API requires a recipient public key."""

    headers = auth_headers("user1", "User@123")

    response = client.post(
        "/api/crypto/hybrid/encrypt",
        headers=headers,
        json={
            "scheme": "ECC",
            "plaintext": "Missing public key test",
        },
    )

    assert response.status_code == 400


# API-10
def test_api_hybrid_decrypt_rejects_tampered_bundle(
    client,
    auth_headers,
    ecc_keypair,
):
    """Verify decrypt API rejects a modified encrypted bundle."""

    headers = auth_headers("user1", "User@123")

    encrypt_response = client.post(
        "/api/crypto/hybrid/encrypt",
        headers=headers,
        json={
            "scheme": "ECC",
            "recipient_public_key_pem": ecc_keypair["public_key_pem"],
            "plaintext": "Tampering test",
        },
    )

    bundle = dict(
        encrypt_response.get_json()["data"]["encrypted_bundle"]
    )

    ciphertext = bytearray(
        base64.b64decode(bundle["ciphertext_b64"])
    )

    ciphertext[0] ^= 0x01

    bundle["ciphertext_b64"] = base64.b64encode(
        bytes(ciphertext)
    ).decode("ascii")

    response = client.post(
        "/api/crypto/hybrid/decrypt",
        headers=headers,
        json={
            "private_key_pem": ecc_keypair["private_key_pem"],
            "encrypted_bundle": bundle,
        },
    )

    assert response.status_code == 400


# API-11
def test_api_crypto_rejects_unauthenticated_request(client):
    """Verify crypto endpoints require authentication."""

    response = client.post(
        "/api/crypto/keys",
        json={
            "algorithm": "ECC",
            "curve": "SECP256R1",
        },
    )

    assert response.status_code == 401

# python -m pytest tests/test_ecc_crypto_api.py -v