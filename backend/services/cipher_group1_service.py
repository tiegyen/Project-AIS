"""Mock classical ciphers group 1: Caesar, Vigenere, Rail Fence, Caesar crack (Cau 1).

Owner: Thanh vien 2 (Cau 1 - Tho / Tu Anh).
Status: MOCK / STUB. Teammate must replace with self-implemented algorithms.
"""

from __future__ import annotations

from typing import Any

from backend.services.cipher_base import AbstractCipher


class CaesarCipher(AbstractCipher):
    """Mock Caesar cipher inheriting from AbstractCipher."""

    @staticmethod
    def _parse_shift(key: Any) -> int:
        try:
            return int(key) % 26
        except (TypeError, ValueError) as exc:
            raise ValueError("Caesar key must be an integer shift.") from exc

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Return mock Caesar ciphertext while preserving interface."""
        # TODO: [Cau 1 - Thanh vien 2] tu cai dat thuat toan that tai day
        shift = self._parse_shift(key)
        return f"[MOCK-CAESAR-ENC key={shift}] {plaintext}"

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Return mock Caesar plaintext while preserving interface."""
        # TODO: [Cau 1 - Thanh vien 2] tu cai dat thuat toan that tai day
        shift = self._parse_shift(key)
        prefix = f"[MOCK-CAESAR-ENC key={shift}] "
        if ciphertext.startswith(prefix):
            return ciphertext[len(prefix) :]
        return f"[MOCK-CAESAR-DEC key={shift}] {ciphertext}"


class VigenereCipher(AbstractCipher):
    """Mock Vigenere cipher inheriting from AbstractCipher."""

    @staticmethod
    def _validate_key(key: Any) -> str:
        cleaned = "".join(ch for ch in str(key or "") if ch.isalpha())
        if not cleaned:
            raise ValueError("Vigenere key must contain at least one A-Z letter.")
        return cleaned.upper()

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Return mock Vigenere ciphertext while preserving interface."""
        # TODO: [Cau 1 - Thanh vien 2] tu cai dat thuat toan that tai day
        norm_key = self._validate_key(key)
        return f"[MOCK-VIGENERE-ENC key={norm_key}] {plaintext}"

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Return mock Vigenere plaintext while preserving interface."""
        # TODO: [Cau 1 - Thanh vien 2] tu cai dat thuat toan that tai day
        norm_key = self._validate_key(key)
        prefix = f"[MOCK-VIGENERE-ENC key={norm_key}] "
        if ciphertext.startswith(prefix):
            return ciphertext[len(prefix) :]
        return f"[MOCK-VIGENERE-DEC key={norm_key}] {ciphertext}"


class RailFenceCipher(AbstractCipher):
    """Mock Rail Fence cipher inheriting from AbstractCipher."""

    @staticmethod
    def _validate_rails(key: Any) -> int:
        try:
            rails = int(key)
        except (TypeError, ValueError) as exc:
            raise ValueError("Rail Fence key must be a positive integer.") from exc
        if rails < 1:
            raise ValueError("Rail Fence rails must be >= 1.")
        return rails

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Return mock Rail Fence ciphertext while preserving interface."""
        # TODO: [Cau 1 - Thanh vien 2] tu cai dat thuat toan that tai day
        rails = self._validate_rails(key)
        return f"[MOCK-RAILFENCE-ENC rails={rails}] {plaintext}"

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Return mock Rail Fence plaintext while preserving interface."""
        # TODO: [Cau 1 - Thanh vien 2] tu cai dat thuat toan that tai day
        rails = self._validate_rails(key)
        prefix = f"[MOCK-RAILFENCE-ENC rails={rails}] "
        if ciphertext.startswith(prefix):
            return ciphertext[len(prefix) :]
        return f"[MOCK-RAILFENCE-DEC rails={rails}] {ciphertext}"


def brute_force_caesar(ciphertext: str) -> list[dict[str, Any]]:
    """Return 25 mock Caesar brute-force candidate rows for UI display."""
    # TODO: [Cau 1 - Thanh vien 2] tu cai dat thuat toan that tai day
    return [
        {
            "shift": shift,
            "plaintext": f"[MOCK-CAESAR-SHIFT-{shift}] {ciphertext}",
            "score": round(26.0 - shift, 2),
            "is_mock": True,
        }
        for shift in range(1, 26)
    ]
