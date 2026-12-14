"""Base64 metadata/token encoding and PNG LSB steganography service (Cau 4).

Owner: Thanh vien 1 (Cau 4 - Base64 & Steganography LSB).
"""

from __future__ import annotations

from typing import Any


class StegoService:
    """Service for Base64 payload encoding and PNG LSB embedding/extraction."""

    def encode_base64_payload(self, payload: dict[str, Any]) -> str:
        """Serialize metadata or token dictionary to a UTF-8 Base64 string."""
        raise NotImplementedError("TODO: implement Base64 payload encoding")

    def decode_base64_payload(self, encoded: str) -> dict[str, Any]:
        """Decode a Base64 payload string back into a dictionary."""
        raise NotImplementedError("TODO: implement Base64 payload decoding")

    def calculate_png_capacity_bytes(self, image_path: str) -> int:
        """Calculate maximum embeddable secret size in bytes for a PNG image."""
        raise NotImplementedError("TODO: implement PNG LSB capacity check")

    def embed_lsb_png(
        self, cover_png_path: str, secret_data: bytes, output_png_path: str
    ) -> dict[str, Any]:
        """Embed backup key or watermark bytes into PNG LSBs and save output_png_path."""
        raise NotImplementedError("TODO: implement PNG LSB embedding")

    def extract_lsb_png(self, stego_png_path: str) -> bytes:
        """Extract hidden bytes from a stego PNG image using embedded length header."""
        raise NotImplementedError("TODO: implement PNG LSB extraction")
