"""PNG LSB Steganography and Base64 payload view (Cau 4)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from PIL import Image
from PyQt5 import uic
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QPixmap
from PyQt5.QtWidgets import QFileDialog, QLabel, QWidget

from desktop_app.services.api_client import ApiClient, ApiError


class StegoView(QWidget):
    """View for Cau 4 PNG LSB embedding/extraction and Base64 encoding."""

    def __init__(
        self,
        api_client: ApiClient | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.api_client = api_client or ApiClient()
        self._last_stego_png_bytes: bytes | None = None

        ui_path = (
            Path(__file__).resolve().parent.parent / "designer" / "stego_view.ui"
        )
        uic.loadUi(str(ui_path), self)

        self.cmbStegoMode.addItems(["backup_key", "watermark"])
        self.btnBrowseStegoPng.clicked.connect(self._handle_browse_png)
        self.btnStegoEncode.clicked.connect(self._handle_encode)
        self.btnStegoDecode.clicked.connect(self._handle_decode)
        self.btnStegoSaveAs.clicked.connect(self._handle_save_png)

    def _render_pixmap(self, label: QLabel, raw_bytes: bytes) -> None:
        pixmap = QPixmap()
        if pixmap.loadFromData(raw_bytes, "PNG"):
            scaled = pixmap.scaled(
                max(260, label.width() - 12),
                max(200, label.height() - 12),
                Qt.KeepAspectRatio,
                Qt.SmoothTransformation,
            )
            label.setPixmap(scaled)
        else:
            label.setText("Invalid PNG preview")

    def _handle_browse_png(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Cover or Stego PNG Image", "", "PNG Images (*.png)"
        )
        if not path:
            return
        self.txtStegoInputPath.setText(path)
        try:
            raw = Path(path).read_bytes()
            self._render_pixmap(self.lblCoverPreview, raw)
            with Image.open(path) as img:
                w, h = img.size
                channels = 3
                capacity_bytes = max(0, (w * h * channels) // 8 - 4)
            self.lblPngCapacity.setText(
                f"Max LSB Capacity: {capacity_bytes:,} bytes ({w}x{h} RGB)"
            )
            self.lblPreviewDimensions.setText(
                f"Resolution: {w}x{h} | Pixel Budget: {w * h:,} pixels"
            )
            self.lblStegoStatus.setText(f"Loaded PNG: {Path(path).name}")
        except OSError as exc:
            self.lblStegoStatus.setText(f"Failed to read PNG: {exc}")

    def _handle_encode(self) -> None:
        png_path = self.txtStegoInputPath.text().strip()
        if not png_path or not Path(png_path).is_file():
            self.lblStegoStatus.setText("Select a valid PNG cover image first.")
            return
        secret_text = self.txtStegoSecretInput.toPlainText()
        if not secret_text.strip():
            self.lblStegoStatus.setText("Enter a secret backup key or watermark.")
            return

        cover_b64 = base64.b64encode(Path(png_path).read_bytes()).decode("ascii")
        mode = self.cmbStegoMode.currentText()
        use_b64 = self.chkBase64Payload.isChecked()

        payload: Any = secret_text
        if use_b64:
            try:
                payload = json.loads(secret_text)
            except ValueError:
                payload = {"mode": mode, "secret": secret_text}

        try:
            res = self.api_client.stego_encode(
                cover_b64, payload, mode=mode, use_base64=use_b64
            )
            out_b64 = res.get("stego_image_b64") or res.get("image_b64") or ""
            if out_b64:
                out_bytes = base64.b64decode(out_b64)
                self._last_stego_png_bytes = out_bytes
                self._render_pixmap(self.lblStegoPreview, out_bytes)
            self.lblStegoStatus.setText(
                f"Embedded payload ({mode}, base64={use_b64}) into PNG."
            )
        except ApiError as exc:
            self.lblStegoStatus.setText(f"Stego encode failed: {exc.message}")

    def _handle_decode(self) -> None:
        stego_bytes = self._last_stego_png_bytes
        png_path = self.txtStegoInputPath.text().strip()
        if png_path and Path(png_path).is_file():
            # Prefer explicit selected file if user chose one for extraction
            if stego_bytes is None or self.lblStegoPreview.pixmap() is None:
                stego_bytes = Path(png_path).read_bytes()
        if not stego_bytes:
            self.lblStegoStatus.setText(
                "Select a stego PNG file or embed a payload first."
            )
            return

        use_b64 = self.chkBase64Payload.isChecked()
        stego_b64 = base64.b64encode(stego_bytes).decode("ascii")
        try:
            res = self.api_client.stego_decode(stego_b64, use_base64=use_b64)
            extracted = (
                res.get("decoded_payload")
                if "decoded_payload" in res
                else res.get("payload", res.get("secret", ""))
            )
            if isinstance(extracted, (dict, list)):
                text = json.dumps(extracted, indent=2, ensure_ascii=False)
            else:
                text = str(extracted or "")
            self.txtStegoExtractedOutput.setPlainText(text)
            self.lblStegoStatus.setText("Extracted hidden payload from PNG.")
        except ApiError as exc:
            self.lblStegoStatus.setText(f"Stego decode failed: {exc.message}")

    def _handle_save_png(self) -> None:
        if not self._last_stego_png_bytes:
            self.lblStegoStatus.setText("Embed a payload first to generate a stego PNG.")
            return
        save_path, _ = QFileDialog.getSaveFileName(
            self, "Save Stego PNG", "vault_stego.png", "PNG Images (*.png)"
        )
        if not save_path:
            return
        try:
            Path(save_path).write_bytes(self._last_stego_png_bytes)
            self.lblStegoStatus.setText(f"Saved stego PNG to {save_path}.")
        except OSError as exc:
            self.lblStegoStatus.setText(f"Save PNG failed: {exc}")
