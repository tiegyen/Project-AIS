import pytest

from cryptography.exceptions import InvalidTag

from backend.services.file_crypto_share_service import (
    FileCryptoShareService
)


def test_encrypt_decrypt_chunk():
    service = FileCryptoShareService()

    file_key = b"A" * 32
    base_nonce = b"12345678"
    chunk_index = 0
    chunk_data = b"Hello AIS Project!"
    aad = b"file-001-chunk-0"

    encrypted = service.encrypt_chunk_gcm(
        file_key,
        base_nonce,
        chunk_index,
        chunk_data,
        aad
    )

    decrypted = service.decrypt_chunk_gcm(
        file_key,
        base_nonce,
        chunk_index,
        encrypted,
        aad
    )

    assert decrypted == chunk_data
    assert encrypted != chunk_data
    assert len(encrypted) == len(chunk_data) + 16


def test_decrypt_rejects_wrong_key():
    service = FileCryptoShareService()

    file_key = b"A" * 32
    base_nonce = b"12345678"
    data = b"Secret data"

    encrypted = service.encrypt_chunk_gcm(
        file_key, base_nonce, 0, data
    )

    with pytest.raises(InvalidTag):
        service.decrypt_chunk_gcm(
            b"B" * 32, base_nonce, 0, encrypted
        )


def test_decrypt_rejects_modified_ciphertext():
    service = FileCryptoShareService()

    file_key = b"A" * 32
    base_nonce = b"12345678"
    data = b"Secret data"

    encrypted = service.encrypt_chunk_gcm(
        file_key, base_nonce, 0, data
    )

    tampered = bytearray(encrypted)
    tampered[0] ^= 1

    with pytest.raises(InvalidTag):
        service.decrypt_chunk_gcm(
            file_key, base_nonce, 0, bytes(tampered)
        )


def test_decrypt_rejects_wrong_aad():
    service = FileCryptoShareService()

    file_key = b"A" * 32
    base_nonce = b"12345678"
    data = b"Secret data"

    encrypted = service.encrypt_chunk_gcm(
        file_key, base_nonce, 0, data, b"correct-aad"
    )

    with pytest.raises(InvalidTag):
        service.decrypt_chunk_gcm(
            file_key, base_nonce, 0, encrypted, b"wrong-aad"
        )

#python -m pytest tests/test_file_crypto_gcm.py -v