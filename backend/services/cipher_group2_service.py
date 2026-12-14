"""Mock classical ciphers group 2: Playfair, Transposition, frequency chart (Cau 1).

Owner: Thanh vien 3 (Cau 1 - Tho / Tu Anh).
Status: MOCK / STUB. Teammate must replace with self-implemented algorithms.
"""

from __future__ import annotations

from typing import Any

from backend.services.cipher_base import AbstractCipher

_MOCK_FREQ_TABLE: tuple[tuple[str, int], ...] = (
    ("A", 8), ("B", 2), ("C", 3), ("D", 4), ("E", 12), ("F", 2),
    ("G", 2), ("H", 6), ("I", 7), ("J", 1), ("K", 1), ("L", 4),
    ("M", 2), ("N", 6), ("O", 7), ("P", 2), ("Q", 1), ("R", 6),
    ("S", 5), ("T", 9), ("U", 3), ("V", 1), ("W", 2), ("X", 1),
    ("Y", 2), ("Z", 1),
)


class PlayfairCipher(AbstractCipher):
    """Mock Playfair cipher inheriting from AbstractCipher."""

    @staticmethod
    def _validate_key(key: Any) -> str:
        cleaned = "".join(ch.upper() for ch in str(key or "") if ch.isalpha())
        if not cleaned:
            raise ValueError("Playfair key must contain at least one letter.")
        return cleaned

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Return mock Playfair ciphertext while preserving interface."""
        # TODO: [Cau 1 - Thanh vien 3] tu cai dat thuat toan that tai day
        norm_key = self._validate_key(key)
        return f"[MOCK-PLAYFAIR-ENC key={norm_key}] {plaintext}"

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Return mock Playfair plaintext while preserving interface."""
        # TODO: [Cau 1 - Thanh vien 3] tu cai dat thuat toan that tai day
        norm_key = self._validate_key(key)
        prefix = f"[MOCK-PLAYFAIR-ENC key={norm_key}] "
        if ciphertext.startswith(prefix):
            return ciphertext[len(prefix) :]
        return f"[MOCK-PLAYFAIR-DEC key={norm_key}] {ciphertext}"


class TranspositionCipher(AbstractCipher):
    """Mock Columnar Transposition cipher inheriting from AbstractCipher."""

    @staticmethod
    def _validate_key(key: Any) -> str:
        raw = str(key or "").strip()
        if not raw:
            raise ValueError("Transposition key cannot be empty.")
        return raw

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Return mock Transposition ciphertext while preserving interface."""
        # TODO: [Cau 1 - Thanh vien 3] tu cai dat thuat toan that tai day
        norm_key = self._validate_key(key)
        return f"[MOCK-TRANSPOSITION-ENC key={norm_key}] {plaintext}"

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Return mock Transposition plaintext while preserving interface."""
        # TODO: [Cau 1 - Thanh vien 3] tu cai dat thuat toan that tai day
        norm_key = self._validate_key(key)
        prefix = f"[MOCK-TRANSPOSITION-ENC key={norm_key}] "
        if ciphertext.startswith(prefix):
            return ciphertext[len(prefix) :]
        return f"[MOCK-TRANSPOSITION-DEC key={norm_key}] {ciphertext}"


def analyze_character_frequency(text: str) -> dict[str, Any]:
    """Return fixed mock A-Z letter distribution so Web/Desktop charts render."""
    # TODO: [Cau 1 - Thanh vien 3] tu cai dat thuat toan that tai day
    _ = text
    frequencies = [
        {"char": ch, "count": cnt, "percent": float(cnt)}
        for ch, cnt in _MOCK_FREQ_TABLE
    ]
    return {"total_letters": 100, "is_mock": True, "frequencies": frequencies}
