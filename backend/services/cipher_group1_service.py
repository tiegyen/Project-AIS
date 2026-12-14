"""Classical ciphers group 1: Caesar, Vigenere, Rail Fence, Caesar brute-force (Cau 1).

Owner: Thanh vien 2 (Cau 1 - Tho / Tu Anh).
Note: All algorithms here must be self-implemented without external cipher libraries.
"""

from __future__ import annotations

from typing import Any

from backend.services.cipher_base import AbstractCipher


class CaesarCipher(AbstractCipher):
    """Caesar shift cipher inheriting from AbstractCipher."""

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Encrypt plaintext by shifting letters using integer key."""
        raise NotImplementedError("TODO: implement Caesar encrypt")

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Decrypt ciphertext by reversing integer shift key."""
        raise NotImplementedError("TODO: implement Caesar decrypt")


class VigenereCipher(AbstractCipher):
    """Polyalphabetic Vigenere cipher inheriting from AbstractCipher."""

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Encrypt plaintext using repeating keyword."""
        raise NotImplementedError("TODO: implement Vigenere encrypt")

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Decrypt ciphertext using repeating keyword."""
        raise NotImplementedError("TODO: implement Vigenere decrypt")


class RailFenceCipher(AbstractCipher):
    """Zigzag Rail Fence transposition cipher inheriting from AbstractCipher."""

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Encrypt plaintext across the specified number of rails."""
        raise NotImplementedError("TODO: implement Rail Fence encrypt")

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Decrypt ciphertext given the number of rails."""
        raise NotImplementedError("TODO: implement Rail Fence decrypt")


def brute_force_caesar(ciphertext: str) -> list[dict[str, Any]]:
    """Try all 25 Caesar shifts and return candidate plaintexts."""
    raise NotImplementedError("TODO: implement Caesar brute-force attack")
