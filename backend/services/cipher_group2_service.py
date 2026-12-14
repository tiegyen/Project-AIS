"""Classical ciphers group 2: Playfair, Transposition, frequency analysis (Cau 1).

Owner: Thanh vien 3 (Cau 1 - Tho / Tu Anh).
Note: All algorithms here must be self-implemented without external cipher libraries.
"""

from __future__ import annotations

from typing import Any

from backend.services.cipher_base import AbstractCipher


class PlayfairCipher(AbstractCipher):
    """Digraph 5x5 Playfair cipher inheriting from AbstractCipher."""

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Encrypt plaintext with a 5x5 Playfair key matrix."""
        raise NotImplementedError("TODO: implement Playfair encrypt")

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Decrypt ciphertext with a 5x5 Playfair key matrix."""
        raise NotImplementedError("TODO: implement Playfair decrypt")


class TranspositionCipher(AbstractCipher):
    """Columnar Transposition cipher inheriting from AbstractCipher."""

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Encrypt plaintext using columnar permutation key."""
        raise NotImplementedError("TODO: implement Columnar Transposition encrypt")

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Decrypt ciphertext using columnar permutation key."""
        raise NotImplementedError("TODO: implement Columnar Transposition decrypt")


def analyze_character_frequency(text: str) -> dict[str, float]:
    """Return letter frequency percentages (A-Z) for chart visualization."""
    raise NotImplementedError("TODO: implement character frequency analysis")
