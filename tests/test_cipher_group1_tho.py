"""Unit tests for Cau 1 classical ciphers: Caesar, Vigenere, Rail Fence, Caesar crack (Tho)."""

from __future__ import annotations

import pytest

from backend.services.cipher_group1_service import (
    CaesarCipher,
    RailFenceCipher,
    VigenereCipher,
    brute_force_caesar,
)


def test_caesar_encrypt_decrypt_and_validation() -> None:
    cipher = CaesarCipher()
    plaintext = "Hello, Security World 2026!"
    ciphertext = cipher.encrypt(plaintext, 3)

    assert ciphertext == "Khoor, Vhfxulwb Zruog 2026!"
    assert cipher.decrypt(ciphertext, 3) == plaintext
    assert cipher.encrypt("HUTECH", 3) == "KXWHFK"
    assert cipher.decrypt(cipher.encrypt("XYZ xyz", -5), -5) == "XYZ xyz"

    with pytest.raises(ValueError):
        cipher.encrypt("ABC", "not-a-number")
    with pytest.raises(ValueError):
        cipher.encrypt("ABC", True)


def test_vigenere_encrypt_decrypt_and_validation() -> None:
    cipher = VigenereCipher()
    assert cipher.encrypt("Attack at dawn!", "LEMON") == "Lxfopv ef rnhr!"
    assert cipher.decrypt("Lxfopv ef rnhr!", "LEMON") == "Attack at dawn!"
    assert cipher.decrypt(cipher.encrypt("HUTECH 2026!", "KEY"), "KEY") == "HUTECH 2026!"

    with pytest.raises(ValueError):
        cipher.encrypt("HELLO", "12345")


def test_rail_fence_encrypt_decrypt_and_validation() -> None:
    cipher = RailFenceCipher()
    assert cipher.encrypt("WEAREDISCOVEREDFLEEATONCE", 3) == "WECRLTEERDSOEEFEAOCAIVDEN"
    assert cipher.decrypt("WECRLTEERDSOEEFEAOCAIVDEN", 3) == "WEAREDISCOVEREDFLEEATONCE"
    assert cipher.encrypt("HUTECH", 2) == "HTCUEH"
    assert cipher.decrypt("HTCUEH", 2) == "HUTECH"
    assert cipher.encrypt("SHORT", 1) == "SHORT"
    assert cipher.decrypt("SHORT", 10) == "SHORT"

    with pytest.raises(ValueError):
        cipher.encrypt("HELLO", 0)
    with pytest.raises(ValueError):
        cipher.encrypt("HELLO", "abc")


def test_brute_force_caesar_ranks_plaintext_first() -> None:
    cipher = CaesarCipher()
    plaintext = "Hello Security World, this is a secret message!"
    ciphertext = cipher.encrypt(plaintext, 7)

    results = brute_force_caesar(ciphertext)
    assert len(results) == 25
    assert {row["shift"] for row in results} == set(range(1, 26))
    assert all(row["is_mock"] is False for row in results)
    assert results[0]["shift"] == 7
    assert results[0]["plaintext"] == plaintext
    assert results[0]["score"] >= results[1]["score"]