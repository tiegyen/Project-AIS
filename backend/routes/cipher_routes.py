"""Classical cipher laboratory REST endpoints (/api/ciphers/*)."""

from __future__ import annotations

from flask import Blueprint

from backend.routes.helpers import api_err, api_ok, get_json_body
from backend.services.cipher_group1_service import (
    CaesarCipher,
    RailFenceCipher,
    VigenereCipher,
    brute_force_caesar,
)
from backend.services.cipher_group2_service import (
    PlayfairCipher,
    TranspositionCipher,
    analyze_character_frequency,
)

cipher_bp = Blueprint("cipher_api", __name__, url_prefix="/api/ciphers")

_CIPHERS = {
    "caesar": CaesarCipher(),
    "vigenere": VigenereCipher(),
    "rail_fence": RailFenceCipher(),
    "rail-fence": RailFenceCipher(),
    "railfence": RailFenceCipher(),
    "playfair": PlayfairCipher(),
    "transposition": TranspositionCipher(),
}


def _normalize_algo(raw: str) -> str:
    return raw.strip().lower().replace(" ", "_")


@cipher_bp.post("/encrypt")
def encrypt_text() -> tuple:
    """Encrypt plaintext using one of the 5 classical ciphers."""
    body = get_json_body()
    algo_raw = str(body.get("algorithm") or "")
    algo = _normalize_algo(algo_raw)
    cipher = _CIPHERS.get(algo)
    if cipher is None:
        return api_err(
            f"Unsupported cipher algorithm: {algo_raw}", 400, "UNSUPPORTED_CIPHER"
        )

    plaintext = str(body.get("plaintext") if "plaintext" in body else body.get("text") or "")
    key = body.get("key")
    try:
        ciphertext = cipher.encrypt(plaintext, key)
    except ValueError as exc:
        return api_err(str(exc), 400, "INVALID_CIPHER_KEY")

    return api_ok(
        {"algorithm": algo, "ciphertext": ciphertext, "result": ciphertext},
        "Encryption complete.",
        200,
    )


@cipher_bp.post("/decrypt")
def decrypt_text() -> tuple:
    """Decrypt ciphertext using one of the 5 classical ciphers."""
    body = get_json_body()
    algo_raw = str(body.get("algorithm") or "")
    algo = _normalize_algo(algo_raw)
    cipher = _CIPHERS.get(algo)
    if cipher is None:
        return api_err(
            f"Unsupported cipher algorithm: {algo_raw}", 400, "UNSUPPORTED_CIPHER"
        )

    ciphertext = str(
        body.get("ciphertext") if "ciphertext" in body else body.get("text") or ""
    )
    key = body.get("key")
    try:
        plaintext = cipher.decrypt(ciphertext, key)
    except ValueError as exc:
        return api_err(str(exc), 400, "INVALID_CIPHER_KEY")

    return api_ok(
        {"algorithm": algo, "plaintext": plaintext, "result": plaintext},
        "Decryption complete.",
        200,
    )


@cipher_bp.post("/caesar-crack")
def caesar_crack() -> tuple:
    """Brute-force all 25 Caesar shifts and rank candidates."""
    body = get_json_body()
    ciphertext = str(
        body.get("ciphertext") if "ciphertext" in body else body.get("text") or ""
    )
    if not ciphertext:
        return api_err("Ciphertext is required.", 400, "INVALID_INPUT")
    candidates = brute_force_caesar(ciphertext)
    return api_ok(
        {"candidates": candidates, "best": candidates[0] if candidates else None},
        "Caesar brute-force complete.",
        200,
    )


@cipher_bp.post("/frequency")
def frequency_analysis() -> tuple:
    """Compute A-Z letter frequency counts and percentages."""
    body = get_json_body()
    text = str(
        body.get("text")
        if "text" in body
        else body.get("ciphertext") or body.get("plaintext") or ""
    )
    result = analyze_character_frequency(text)
    return api_ok(result, "Character frequency analysis complete.", 200)
