
from __future__ import annotations
from pathlib import Path
import base64
import sys
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

def test_ecc_hybrid_encrypt_decrypt_api(client, auth_headers) -> None:
    """Verify real ECC hybrid encryption/decryption through REST API."""

    # 1. Authenticate
    headers = auth_headers("user1", "User@123")

    # 2. Generate a real ECC keypair through API
    key_resp = client.post(
        "/api/crypto/keys",
        headers=headers,
        json={
            "algorithm": "ECC",
            "curve": "SECP256R1",
        },
    )

    assert key_resp.status_code == 201

    key_data = key_resp.get_json()["data"]
    public_key_pem = key_data["public_key_pem"]
    private_key_pem = key_data["private_key_pem"]

    # 3. Prepare binary plaintext
    original_plaintext = b"Secure File Vault - ECC Hybrid API Test"
    plaintext_b64 = base64.b64encode(original_plaintext).decode("ascii")

    # 4. Encrypt through API
    encrypt_resp = client.post(
        "/api/crypto/hybrid/encrypt",
        headers=headers,
        json={
            "scheme": "ECC",
            "recipient_public_key_pem": public_key_pem,
            "plaintext_b64": plaintext_b64,
        },
    )

    assert encrypt_resp.status_code == 200

    encrypt_data = encrypt_resp.get_json()["data"]
    encrypted_bundle = encrypt_data["encrypted_bundle"]

    assert encrypt_data["scheme"] == "ECC"
    assert encrypted_bundle["scheme"] == "ECC"
    assert encrypted_bundle["is_mock"] is False

    # Check essential ECC hybrid fields
    assert encrypted_bundle["ciphertext_b64"]
    assert encrypted_bundle["nonce_b64"]
    assert encrypted_bundle["wrapped_key_b64"]
    assert encrypted_bundle["ephemeral_public_pem"]
    assert encrypted_bundle["salt_b64"]
    assert encrypted_bundle["wrap_nonce_b64"]

    # 5. Decrypt through API
    decrypt_resp = client.post(
        "/api/crypto/hybrid/decrypt",
        headers=headers,
        json={
            "private_key_pem": private_key_pem,
            "encrypted_bundle": encrypted_bundle,
        },
    )

    assert decrypt_resp.status_code == 200

    decrypt_data = decrypt_resp.get_json()["data"]

    # 6. Verify recovered plaintext
    recovered_plaintext = base64.b64decode(
        decrypt_data["plaintext_b64"]
    )

    assert recovered_plaintext == original_plaintext

# python -m pytest tests/test_ecc_hybrid_api.py -v