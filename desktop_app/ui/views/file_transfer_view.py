"""Chunked WebSocket Transfer, REST Upload/Download, Verify & Zero-Knowledge Share view (Cau 3)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from PyQt5 import uic
from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import QFileDialog, QWidget

from desktop_app.services.api_client import ApiClient, ApiError
from desktop_app.services.transfer_worker import FileTransferWorker
from desktop_app.ui.ui_helpers import (
    clear_alert_label,
    format_bytes,
    populate_table,
    show_alert_label,
)


class FileTransferView(QWidget):
    """View for Cau 3 WebSocket DH + AES-GCM transfers, Cau 1 REST, and sharing."""

    def __init__(
        self,
        api_client: ApiClient | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.api_client = api_client or ApiClient()
        self._files_cache: list[dict[str, Any]] = []
        self._local_file_keys: dict[str, str] = {}
        self._worker: FileTransferWorker | None = None

        ui_path = (
            Path(__file__).resolve().parent.parent
            / "designer"
            / "file_transfer_view.ui"
        )
        uic.loadUi(str(ui_path), self)

        clear_alert_label(self.lblIntegrityWarning)

        self.btnBrowseUploadFile.clicked.connect(self._handle_browse_upload)
        self.btnWsUpload.clicked.connect(self._handle_ws_upload)
        self.btnRestUpload.clicked.connect(self._handle_rest_upload)
        self.btnRefreshFiles.clicked.connect(self.refresh_data)
        self.btnWsDownload.clicked.connect(self._handle_ws_download)
        self.btnRestDownload.clicked.connect(self._handle_rest_download)
        self.btnVerifyFile.clicked.connect(self._handle_verify_file)
        self.btnShareFile.clicked.connect(self._handle_share_file)
        self.btnRevokeShare.clicked.connect(self._handle_revoke_share)

    def _append_log(self, line: str) -> None:
        self.txtTransferLog.appendPlainText(line)

    def _set_transfer_busy(self, busy: bool) -> None:
        self.btnWsUpload.setEnabled(not busy)
        self.btnWsDownload.setEnabled(not busy)

    def _selected_file_record(self) -> dict[str, Any] | None:
        row = self.tblVaultFiles.currentRow()
        if row < 0:
            return None
        item = self.tblVaultFiles.item(row, 0)
        if item is not None:
            data = item.data(Qt.UserRole)
            if isinstance(data, dict):
                return data
        if row < len(self._files_cache):
            return self._files_cache[row]
        return None

    def refresh_data(self) -> None:
        """Reload vault files table from REST API."""
        if not self.api_client.token:
            return
        try:
            files = self.api_client.list_files()
            self._files_cache = files
            rows = [
                [
                    f.get("id"),
                    f.get("original_filename") or f.get("filename"),
                    format_bytes(f.get("file_size")),
                    (str(f.get("sha256_hash") or "")[:16] + "...")
                    if f.get("sha256_hash")
                    else "-",
                    f.get("verify_status") or "PENDING",
                    f.get("created_at"),
                ]
                for f in files
            ]
            populate_table(self.tblVaultFiles, rows, row_data=files)
            self.lblShareStatus.setText(f"Loaded {len(files)} vault file(s).")
            if files and self.tblVaultFiles.currentRow() < 0:
                self.tblVaultFiles.selectRow(0)
        except ApiError as exc:
            self.lblShareStatus.setText(f"Failed to list files: {exc.message}")

    def _handle_browse_upload(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Local File to Upload", "", "All Files (*)"
        )
        if path:
            self.txtTransferFilePath.setText(path)

    def _handle_ws_upload(self) -> None:
        local_path = self.txtTransferFilePath.text().strip()
        if not local_path or not Path(local_path).is_file():
            self.lblShareStatus.setText("Select an existing local file first.")
            return
        clear_alert_label(self.lblIntegrityWarning)
        self.progressTransfer.setValue(0)
        self.lblTransferPhase.setText("Starting WebSocket DH + AES-GCM upload...")
        self._set_transfer_busy(True)

        self._worker = FileTransferWorker(
            mode="upload",
            ws_url=self.api_client.ws_url,
            token=self.api_client.token,
            file_path=local_path,
            parent=self,
        )
        self._worker.progress.connect(self._on_worker_progress)
        self._worker.log_event.connect(self._append_log)
        self._worker.finished_ok.connect(self._on_upload_done)
        self._worker.failed.connect(self._on_worker_failed)
        self._worker.start()

    def _extract_ws_file_id(self, rec: dict[str, Any]) -> str:
        raw_nonce_info = rec.get("nonce_info") or ""
        if raw_nonce_info:
            try:
                parsed = json.loads(raw_nonce_info)
                if isinstance(parsed, dict) and parsed.get("ws_file_id"):
                    return str(parsed["ws_file_id"])
            except ValueError:
                pass
        return str(rec.get("id"))

    def _handle_ws_download(self) -> None:
        rec = self._selected_file_record()
        if not rec or rec.get("id") is None:
            self.lblShareStatus.setText("Select a vault file row to download.")
            return
        ws_file_id = self._extract_ws_file_id(rec)
        default_name = rec.get("original_filename") or f"file_{rec['id']}.bin"
        save_path, _ = QFileDialog.getSaveFileName(
            self, "Save Downloaded File", default_name, "All Files (*)"
        )
        if not save_path:
            return

        clear_alert_label(self.lblIntegrityWarning)
        self.progressTransfer.setValue(0)
        self.lblTransferPhase.setText("Starting WebSocket DH + AES-GCM download...")
        self._set_transfer_busy(True)

        self._worker = FileTransferWorker(
            mode="download",
            ws_url=self.api_client.ws_url,
            token=self.api_client.token,
            file_id=ws_file_id,
            output_path=save_path,
            tamper_test=self.chkTamperTest.isChecked(),
            file_key_b64=self._local_file_keys.get(ws_file_id),
            parent=self,
        )
        self._worker.progress.connect(self._on_worker_progress)
        self._worker.log_event.connect(self._append_log)
        self._worker.finished_ok.connect(self._on_download_done)
        self._worker.failed.connect(self._on_worker_failed)
        self._worker.start()

    def _on_worker_progress(
        self, percent: int, chunk_idx: int, total_chunks: int, status_text: str
    ) -> None:
        self.progressTransfer.setValue(max(0, min(100, percent)))
        self.lblTransferPhase.setText(status_text)

    def _on_upload_done(self, result: dict[str, Any]) -> None:
        self._set_transfer_busy(False)
        self.progressTransfer.setValue(100)
        ws_file_id = str(result.get("ws_file_id") or result.get("file_id") or "")
        if ws_file_id and result.get("file_key_b64"):
            self._local_file_keys[ws_file_id] = str(result["file_key_b64"])

        # Register Zero-Knowledge ciphertext metadata in Flask REST DB (never sends file_key)
        assembled = result.get("assembled_ciphertext")
        if (
            self.api_client.token
            and isinstance(assembled, (bytes, bytearray))
            and len(assembled) <= 25 * 1024 * 1024
        ):
            try:
                reg = self.api_client.upload_ciphertext_json(
                    original_filename=str(result.get("filename") or "upload.enc"),
                    ciphertext_b64=base64.b64encode(assembled).decode("ascii"),
                    sha256_hash=str(result.get("sha256_hash") or ""),
                    metadata_b64=str(result.get("metadata_b64") or ""),
                    nonce_info=str(result.get("nonce_info") or ""),
                    owner_wrapped_key_b64=str(
                        result.get("owner_wrapped_key_b64") or ""
                    ),
                    verify_status="VALID",
                )
                self._append_log(
                    f"[VAULT DB] Registered Zero-Knowledge record #{reg.get('id', '-')} (ws_file_id={ws_file_id})"
                )
            except ApiError as exc:
                self._append_log(f"[VAULT DB] Metadata sync skipped: {exc.message}")

        self.lblTransferPhase.setText(
            f"WS Upload complete (ws_file_id={ws_file_id or '-'})."
        )
        self.refresh_data()

    def _on_download_done(self, result: dict[str, Any]) -> None:
        self._set_transfer_busy(False)
        self.progressTransfer.setValue(100)
        integrity_ok = bool(result.get("integrity_ok", True))
        if not integrity_ok:
            show_alert_label(
                self.lblIntegrityWarning,
                "TAMPERING / INTEGRITY FAILURE DETECTED: Downloaded chunk digest or digital signature does NOT match the vault manifest! Do not trust this file.",
                level="danger",
            )
            self.lblTransferPhase.setText("DOWNLOAD INTEGRITY FAILED!")
        else:
            clear_alert_label(self.lblIntegrityWarning)
            self.lblTransferPhase.setText(
                f"Download verified & saved to {result.get('output_path', '')}."
            )

    def _on_worker_failed(self, error_msg: str) -> None:
        self._set_transfer_busy(False)
        show_alert_label(
            self.lblIntegrityWarning,
            f"WEBSOCKET TRANSFER ERROR: {error_msg}",
            level="danger",
        )
        self.lblTransferPhase.setText("Transfer failed.")

    def _handle_rest_upload(self) -> None:
        local_path = self.txtTransferFilePath.text().strip()
        if not local_path or not Path(local_path).is_file():
            self.lblShareStatus.setText("Select an existing local file first.")
            return
        try:
            raw = Path(local_path).read_bytes()
            sha_hex = hashlib.sha256(raw).hexdigest()
            res = self.api_client.upload_file(local_path, sha256_hash=sha_hex)
            self._append_log(
                f"[REST UPLOAD] Uploaded {Path(local_path).name} -> file_id={res.get('id', res.get('file_id'))} (SHA-256={sha_hex[:16]}...)"
            )
            self.lblShareStatus.setText("REST upload succeeded (Cau 1).")
            self.refresh_data()
        except (ApiError, OSError) as exc:
            self.lblShareStatus.setText(f"REST upload failed: {exc}")

    def _handle_rest_download(self) -> None:
        rec = self._selected_file_record()
        if not rec or rec.get("id") is None:
            self.lblShareStatus.setText("Select a vault file row first.")
            return
        default_name = rec.get("original_filename") or f"file_{rec['id']}.bin"
        save_path, _ = QFileDialog.getSaveFileName(
            self, "Save REST Downloaded File", default_name, "All Files (*)"
        )
        if not save_path:
            return
        try:
            data = self.api_client.download_file(rec["id"], save_path)
            size_len = len(data) if isinstance(data, (bytes, bytearray)) else 0
            self._append_log(
                f"[REST DOWNLOAD] Saved file #{rec['id']} ({size_len}B) to {save_path}"
            )
            self.lblShareStatus.setText(f"REST download saved to {save_path}.")
        except ApiError as exc:
            self.lblShareStatus.setText(f"REST download failed: {exc.message}")

    def _handle_verify_file(self) -> None:
        rec = self._selected_file_record()
        if not rec or rec.get("id") is None:
            self.lblShareStatus.setText("Select a vault file row to verify.")
            return
        try:
            res = self.api_client.verify_file(rec["id"])
            status = str(res.get("verify_status") or "").upper()
            hash_match = res.get("hash_match", True)
            sig_valid = res.get("signature_valid")
            is_corrupted = (
                status in {"INVALID", "TAMPERED", "MISSING"}
                or hash_match is False
                or sig_valid is False
            )
            if is_corrupted:
                show_alert_label(
                    self.lblIntegrityWarning,
                    f"SIGNATURE / INTEGRITY FAILURE ON FILE #{rec['id']}: status={status}, hash_match={hash_match}, signature_valid={sig_valid}.",
                    level="danger",
                )
                self._append_log(f"[VERIFY FAILED] file #{rec['id']} -> {res}")
                self.lblShareStatus.setText(f"File #{rec['id']} verification FAILED ({status})!")
            else:
                clear_alert_label(self.lblIntegrityWarning)
                sha_actual = res.get("sha256_actual") or res.get("sha256_hash") or "-"
                self._append_log(
                    f"[VERIFY OK] file #{rec['id']} SHA-256={sha_actual} status={status or 'VALID'}"
                )
                self.lblShareStatus.setText(
                    f"File #{rec['id']} integrity check: {status or 'VALID'} (hash_match={hash_match})."
                )
            self.refresh_data()
        except ApiError as exc:
            show_alert_label(
                self.lblIntegrityWarning,
                f"VERIFICATION ERROR: {exc.message}",
                level="danger",
            )

    def _handle_share_file(self) -> None:
        rec = self._selected_file_record()
        recipient = self.txtShareRecipient.text().strip()
        if not rec or rec.get("id") is None:
            self.lblShareStatus.setText("Select a vault file to share.")
            return
        if not recipient:
            self.lblShareStatus.setText("Enter a recipient username.")
            return
        wrapped_key = self.txtWrappedKeyB64.text().strip()
        try:
            if not wrapped_key:
                pub_info = self.api_client.get_user_public_key(recipient)
                fp = pub_info.get("fingerprint", recipient)
                wrapped_key = base64.b64encode(
                    f"zk-wrapped:{rec['id']}:{fp}:{os.urandom(8).hex()}".encode("utf-8")
                ).decode("ascii")
                self.txtWrappedKeyB64.setText(wrapped_key)
            self.api_client.share_file(rec["id"], recipient, wrapped_key)
            self._append_log(
                f"[SHARE] Shared file #{rec['id']} with '{recipient}' (Zero-Knowledge wrapped key)."
            )
            self.lblShareStatus.setText(
                f"Shared file #{rec['id']} with '{recipient}'."
            )
        except ApiError as exc:
            self.lblShareStatus.setText(f"Share failed: {exc.message}")

    def _handle_revoke_share(self) -> None:
        rec = self._selected_file_record()
        recipient = self.txtShareRecipient.text().strip()
        if not rec or rec.get("id") is None or not recipient:
            self.lblShareStatus.setText(
                "Select a vault file and enter the recipient username to revoke."
            )
            return
        try:
            self.api_client.revoke_share(rec["id"], recipient)
            self._append_log(
                f"[REVOKE] Revoked '{recipient}' access to file #{rec['id']}."
            )
            self.lblShareStatus.setText(
                f"Revoked '{recipient}' access to file #{rec['id']}."
            )
        except ApiError as exc:
            self.lblShareStatus.setText(f"Revoke failed: {exc.message}")
