"""Mock Base64 payload encoding and PNG LSB steganography stub (Cau 4).

Owner: Thanh vien 1 (Cau 4 - Base64 & Steganography LSB).
Status: MOCK / STUB. Teammate must implement real pixel bit embedding/extraction.
"""

from __future__ import annotations

import base64
import json
import shutil
from typing import Any

from PIL import Image


class StegoService:
    """Mock service for Base64 payloads and PNG LSB steganography UI integration."""

    def encode_base64_payload(self, payload: dict[str, Any] | str | bytes) -> str:
        """Encode dict/text/bytes payload into UTF-8 Base64 string."""
        # TODO: [Cau 4 - Thanh vien 1] tu cai dat thuat toan that tai day
        if isinstance(payload, dict):
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        elif isinstance(payload, str):
            raw = payload.encode("utf-8")
        elif isinstance(payload, (bytes, bytearray)):
            raw = bytes(payload)
        else:
            raise TypeError("Unsupported payload type for Base64 encoding.")
        return base64.b64encode(raw).decode("ascii")

    def decode_base64_payload(self, encoded: str) -> dict[str, Any]:
        """Decode a Base64 string into a dictionary or text wrapper."""
        # TODO: [Cau 4 - Thanh vien 1] tu cai dat thuat toan that tai day
        raw = base64.b64decode(encoded.encode("ascii"))
        text = raw.decode("utf-8", errors="replace")
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
            return {"value": parsed}
        except json.JSONDecodeError:
            return {"text": text}

    def _validate_png_dimensions(self, image_path: str) -> tuple[int, int]:
        """Open image via Pillow, require PNG format, and return (width, height)."""
        with Image.open(image_path) as img:
            if (img.format or "").upper() != "PNG":
                raise ValueError("Steganography requires lossless PNG format.")
            return img.size

    def calculate_png_capacity_bytes(self, image_path: str) -> int:
        """Calculate theoretical 1-bit RGB LSB capacity in bytes for a PNG image."""
        # TODO: [Cau 4 - Thanh vien 1] tu cai dat thuat toan that tai day
        width, height = self._validate_png_dimensions(image_path)
        return max(0, ((width * height * 3) // 8) - 4)

    def embed_lsb_png(
        self,
        cover_png_path: str,
        secret_data: bytes | str,
        output_png_path: str,
        mode: str = "backup_key",
    ) -> dict[str, Any]:
        """Validate PNG capacity and write a mock stego PNG copy without altering pixels."""
        # TODO: [Cau 4 - Thanh vien 1] tu cai dat thuat toan that tai day
        if mode not in {"backup_key", "watermark"}:
            raise ValueError("Stego mode must be 'backup_key' or 'watermark'.")
        raw_secret = (
            secret_data.encode("utf-8")
            if isinstance(secret_data, str)
            else bytes(secret_data)
        )
        capacity = self.calculate_png_capacity_bytes(cover_png_path)
        if len(raw_secret) > capacity:
            raise ValueError(
                f"Secret ({len(raw_secret)} B) exceeds PNG capacity ({capacity} B)."
            )
        shutil.copyfile(cover_png_path, output_png_path)
        return {
            "mode": mode,
            "embedded_bytes": len(raw_secret),
            "capacity_bytes": capacity,
            "utilization_percent": round((len(raw_secret) * 100.0) / max(1, capacity), 2),
            "output_path": str(output_png_path),
            "is_mock": True,
        }

    def extract_lsb_png(self, stego_png_path: str) -> bytes:
        """Validate PNG and return a mock extracted payload."""
        # TODO: [Cau 4 - Thanh vien 1] tu cai dat thuat toan that tai day
        self._validate_png_dimensions(stego_png_path)
        return b"[MOCK] Extracted LSB payload from PNG"
