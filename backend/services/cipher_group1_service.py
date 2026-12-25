"""Classical ciphers group 1: Caesar, Vigenere, Rail Fence, Caesar crack (Cau 1).

Owner: Thanh vien 2 (Cau 1 - Tho).
Implements AbstractCipher for Caesar, Vigenere, Rail Fence and frequency-based Caesar brute-force.
"""

from __future__ import annotations

import math
import re
from typing import Any

from backend.services.cipher_base import AbstractCipher

# Tần suất xuất hiện chữ cái tiếng Anh (%) dùng để chấm điểm tự động khi bẻ khóa Caesar
_ENGLISH_LETTER_FREQ: dict[str, float] = {
    "a": 8.167,
    "b": 1.492,
    "c": 2.782,
    "d": 4.253,
    "e": 12.702,
    "f": 2.228,
    "g": 2.015,
    "h": 6.094,
    "i": 6.966,
    "j": 0.153,
    "k": 0.772,
    "l": 4.025,
    "m": 2.406,
    "n": 6.749,
    "o": 7.507,
    "p": 1.929,
    "q": 0.095,
    "r": 5.987,
    "s": 6.327,
    "t": 9.056,
    "u": 2.758,
    "v": 0.978,
    "w": 2.360,
    "x": 0.150,
    "y": 1.974,
    "z": 0.074,
}

_ENGLISH_FREQ_NORM: float = math.sqrt(sum(v * v for v in _ENGLISH_LETTER_FREQ.values()))

_COMMON_WORDS: set[str] = {
    "a", "about", "admin", "all", "an", "and", "are", "as", "at", "attack",
    "be", "brown", "but", "by", "caesar", "cipher", "client", "code", "crypto",
    "data", "dawn", "day", "decrypt", "do", "dog", "encrypt", "file", "flag",
    "flask", "for", "fox", "from", "get", "go", "good", "have", "he", "hello",
    "help", "her", "his", "i", "if", "in", "information", "is", "it", "jumps",
    "key", "lab", "lazy", "me", "meet", "message", "midnight", "morning", "my",
    "network", "night", "not", "of", "on", "one", "or", "out", "over", "password",
    "please", "project", "python", "quick", "say", "secret", "security", "server",
    "she", "so", "system", "test", "thank", "that", "the", "their", "there",
    "they", "this", "time", "to", "up", "vault", "we", "what", "which", "who",
    "will", "with", "world", "would", "you",
}

_COMMON_BIGRAMS: set[str] = {
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es",
    "or", "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng",
    "se", "ha", "as", "ou", "io", "le", "ve", "co", "me", "de", "hi", "ri",
    "ro", "ic", "ne", "ea", "ra", "ce", "ll", "wo", "rl", "ld",
}


class CaesarCipher(AbstractCipher):
    """Caesar shift cipher inheriting from AbstractCipher."""

    @staticmethod
    def _parse_shift(key: Any) -> int:
        if isinstance(key, bool):
            raise ValueError("Caesar key must be an integer shift.")
        try:
            return int(key) % 26
        except (TypeError, ValueError) as exc:
            raise ValueError("Caesar key must be an integer shift.") from exc

    @staticmethod
    def _shift_text(text: str, shift: int) -> str:
        shift = shift % 26
        result: list[str] = []
        for ch in str(text):
            if "A" <= ch <= "Z":
                result.append(chr((ord(ch) - ord("A") + shift) % 26 + ord("A")))
            elif "a" <= ch <= "z":
                result.append(chr((ord(ch) - ord("a") + shift) % 26 + ord("a")))
            else:
                result.append(ch)
        return "".join(result)

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Encrypt plaintext by shifting ASCII letters forward by key mod 26."""
        shift = self._parse_shift(key)
        return self._shift_text(plaintext, shift)

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Decrypt ciphertext by shifting ASCII letters backward by key mod 26."""
        shift = self._parse_shift(key)
        return self._shift_text(ciphertext, -shift)


class VigenereCipher(AbstractCipher):
    """Vigenere polyalphabetic cipher inheriting from AbstractCipher."""

    @staticmethod
    def _validate_key(key: Any) -> str:
        cleaned = "".join(
            ch.upper() for ch in str(key or "") if ch.isascii() and ch.isalpha()
        )
        if not cleaned:
            raise ValueError("Vigenere key must contain at least one A-Z letter.")
        return cleaned

    @classmethod
    def _transform(cls, text: str, key: Any, decrypt: bool = False) -> str:
        norm_key = cls._validate_key(key)
        key_len = len(norm_key)
        key_idx = 0
        result: list[str] = []

        for ch in str(text):
            if "A" <= ch <= "Z" or "a" <= ch <= "z":
                shift = ord(norm_key[key_idx % key_len]) - ord("A")
                if decrypt:
                    shift = -shift
                base = ord("A") if "A" <= ch <= "Z" else ord("a")
                result.append(chr((ord(ch) - base + shift) % 26 + base))
                key_idx += 1
            else:
                result.append(ch)
        return "".join(result)

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Encrypt plaintext using Vigenere cipher."""
        return self._transform(plaintext, key, decrypt=False)

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Decrypt ciphertext using Vigenere cipher."""
        return self._transform(ciphertext, key, decrypt=True)


class RailFenceCipher(AbstractCipher):
    """Rail Fence transposition cipher inheriting from AbstractCipher."""

    @staticmethod
    def _validate_rails(key: Any) -> int:
        if isinstance(key, bool):
            raise ValueError("Rail Fence key must be a positive integer.")
        try:
            rails = int(key)
        except (TypeError, ValueError) as exc:
            raise ValueError("Rail Fence key must be a positive integer.") from exc
        if rails < 1:
            raise ValueError("Rail Fence rails must be >= 1.")
        return rails

    @staticmethod
    def _zigzag_pattern(length: int, rails: int) -> list[int]:
        pattern: list[int] = []
        row, step = 0, 1
        for _ in range(length):
            pattern.append(row)
            if row == 0:
                step = 1
            elif row == rails - 1:
                step = -1
            row += step
        return pattern

    def encrypt(self, plaintext: str, key: Any) -> str:
        """Encrypt plaintext using zigzag Rail Fence cipher."""
        rails = self._validate_rails(key)
        text = str(plaintext)
        if rails == 1 or rails >= len(text):
            return text

        fence: list[list[str]] = [[] for _ in range(rails)]
        for ch, row in zip(text, self._zigzag_pattern(len(text), rails)):
            fence[row].append(ch)
        return "".join("".join(rail) for rail in fence)

    def decrypt(self, ciphertext: str, key: Any) -> str:
        """Decrypt ciphertext encrypted with zigzag Rail Fence cipher."""
        rails = self._validate_rails(key)
        text = str(ciphertext)
        n = len(text)
        if rails == 1 or rails >= n:
            return text

        pattern = self._zigzag_pattern(n, rails)
        rail_counts = [pattern.count(r) for r in range(rails)]

        rail_chars: list[list[str]] = []
        idx = 0
        for count in rail_counts:
            rail_chars.append(list(text[idx : idx + count]))
            idx += count

        rail_pos = [0] * rails
        result: list[str] = []
        for row in pattern:
            result.append(rail_chars[row][rail_pos[row]])
            rail_pos[row] += 1
        return "".join(result)


def _score_candidate(text: str) -> float:
    """Score a Caesar decryption candidate in range [0.0, 100.0]."""
    letters = [ch.lower() for ch in text if "A" <= ch <= "Z" or "a" <= ch <= "z"]
    if not letters:
        return 0.0

    # 1. Độ tương đồng tần suất chữ cái tiếng Anh (tối đa 50 điểm)
    counts: dict[str, int] = {}
    for ch in letters:
        counts[ch] = counts.get(ch, 0) + 1
    obs_norm = math.sqrt(sum(c * c for c in counts.values()))
    dot = sum(counts[ch] * _ENGLISH_LETTER_FREQ[ch] for ch in counts)
    freq_score = (dot / (obs_norm * _ENGLISH_FREQ_NORM)) * 50.0 if obs_norm > 0 else 0.0

    # 2. Điểm khớp từ tiếng Anh phổ biến (tối đa 40 điểm)
    words = re.findall(r"[a-z]+", text.lower())
    word_score = (
        (sum(1 for w in words if w in _COMMON_WORDS) / len(words)) * 40.0
        if words
        else 0.0
    )

    # 3. Điểm khớp cặp chữ cái (bigram) phổ biến (tối đa 10 điểm)
    if len(letters) >= 2:
        bigrams = [letters[i] + letters[i + 1] for i in range(len(letters) - 1)]
        bigram_score = (
            sum(1 for bg in bigrams if bg in _COMMON_BIGRAMS) / len(bigrams)
        ) * 10.0
    else:
        bigram_score = 0.0

    return round(min(100.0, freq_score + word_score + bigram_score), 2)


def brute_force_caesar(ciphertext: str) -> list[dict[str, Any]]:
    """Try all 25 Caesar shifts (1..25) and rank candidates by likelihood score."""
    cipher = CaesarCipher()
    candidates: list[dict[str, Any]] = []
    for shift in range(1, 26):
        decrypted = cipher.decrypt(ciphertext, shift)
        candidates.append(
            {
                "shift": shift,
                "plaintext": decrypted,
                "score": _score_candidate(decrypted),
                "is_mock": False,
            }
        )
    candidates.sort(key=lambda item: (-item["score"], item["shift"]))
    return candidates