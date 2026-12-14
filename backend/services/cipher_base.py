"""Shared abstract base class for all classical ciphers (Cau 1)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class AbstractCipher(ABC):
    """Base contract for Caesar, Vigenere, Rail Fence, Playfair, Transposition."""

    @abstractmethod
    def encrypt(self, plaintext: str, key: Any) -> str:
        """Encrypt plaintext with the cipher-specific key."""

    @abstractmethod
    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Decrypt ciphertext with the cipher-specific key."""
