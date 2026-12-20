import pytest

from backend.services.file_crypto_share_service import (
    FileCryptoShareService,
)


def test_dh_shared_secret_matches():
    service = FileCryptoShareService()

    # Alice generates her key pair
    alice_private, alice_public = service.dh_generate_keypair()

    # Bob generates his key pair
    bob_private, bob_public = service.dh_generate_keypair()

    # Both sides compute the shared secret
    alice_secret = service.dh_compute_shared_secret(
        alice_private,
        bob_public
    )

    bob_secret = service.dh_compute_shared_secret(
        bob_private,
        alice_public
    )

    assert alice_secret == bob_secret


def test_dh_session_keys_match():
    service = FileCryptoShareService()

    alice_private, alice_public = service.dh_generate_keypair()
    bob_private, bob_public = service.dh_generate_keypair()

    alice_secret = service.dh_compute_shared_secret(
        alice_private, bob_public
    )

    bob_secret = service.dh_compute_shared_secret(
        bob_private, alice_public
    )

    alice_key = service.derive_session_key(alice_secret)
    bob_key = service.derive_session_key(bob_secret)

    assert len(alice_key) == 32
    assert alice_key == bob_key


def test_dh_generates_different_private_keys():
    service = FileCryptoShareService()

    private_a, public_a = service.dh_generate_keypair()
    private_b, public_b = service.dh_generate_keypair()

    assert private_a != private_b
    assert public_a != public_b


def test_dh_rejects_invalid_peer_public():
    service = FileCryptoShareService()

    private_key, _ = service.dh_generate_keypair()

    with pytest.raises(ValueError):
        service.dh_compute_shared_secret(
            private_key,
            1
        )


def test_dh_rejects_invalid_shared_secret():
    service = FileCryptoShareService()

    with pytest.raises(ValueError):
        service.derive_session_key(1)