"""Asymmetric Keys, Digital Signatures, Hybrid Crypto & Benchmark view (Cau 2)."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from PyQt5 import uic
from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import QFileDialog, QWidget

from desktop_app.services.api_client import ApiClient, ApiError
from desktop_app.ui.ui_helpers import populate_table, set_dynamic_property


class KeyCryptoView(QWidget):
    """View for Cau 2 RSA/ECC key management, sign/verify, hybrid crypto, and benchmark."""

    def __init__(
        self,
        api_client: ApiClient | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.api_client = api_client or ApiClient()
        self._keys_cache: list[dict[str, Any]] = []
        self._session_private_keys: dict[int, str] = {}
        self._last_imported_private_pem: str | None = None

        ui_path = (
            Path(__file__).resolve().parent.parent / "designer" / "key_crypto_view.ui"
        )
        uic.loadUi(str(ui_path), self)

        self.cmbKeyAlgo.addItems(["RSA", "ECC"])
        self._sync_key_size_options()
        self.cmbHybridScheme.addItems(["RSA", "ECC"])

        self.cmbKeyAlgo.currentTextChanged.connect(self._sync_key_size_options)
        self.btnGenerateKey.clicked.connect(self._handle_generate_key)
        self.btnRefreshKeys.clicked.connect(self.refresh_data)
        self.btnRevokeKey.clicked.connect(self._handle_revoke_key)
        self.tblKeys.itemSelectionChanged.connect(self._on_key_selected)
        self.btnExportPrivateKey.clicked.connect(self._handle_export_key)
        self.btnImportPrivateKey.clicked.connect(self._handle_import_key)

        self.btnBrowseSignFile.clicked.connect(self._handle_browse_sign_file)
        self.btnSignData.clicked.connect(self._handle_sign_data)
        self.btnVerifyData.clicked.connect(self._handle_verify_data)

        self.btnLookupRecipientKey.clicked.connect(self._handle_lookup_recipient)
        self.btnBrowseHybridFile.clicked.connect(self._handle_browse_hybrid_file)
        self.btnHybridEncrypt.clicked.connect(self._handle_hybrid_encrypt)
        self.btnHybridDecrypt.clicked.connect(self._handle_hybrid_decrypt)

        self.btnRunBenchmark.clicked.connect(self._handle_run_benchmark)

    def _sync_key_size_options(self) -> None:
        self.cmbKeySize.clear()
        if self.cmbKeyAlgo.currentText().upper() == "RSA":
            self.cmbKeySize.addItems(["2048", "3072", "4096"])
        else:
            self.cmbKeySize.addItems(["SECP256R1", "SECP384R1", "SECP521R1"])

    def refresh_data(self) -> None:
        """Load keys from REST API if authenticated."""
        if not self.api_client.token:
            return
        try:
            keys = self.api_client.list_keys()
            self._keys_cache = keys
            rows = [
                [
                    k.get("id"),
                    k.get("algorithm"),
                    k.get("key_size_or_curve"),
                    k.get("fingerprint"),
                    k.get("status"),
                    k.get("created_at"),
                ]
                for k in keys
            ]
            populate_table(self.tblKeys, rows, row_data=keys)
            self._refresh_key_combos(keys)
            self.lblKeyActionStatus.setText(f"Loaded {len(keys)} key record(s).")
            if keys and self.tblKeys.currentRow() < 0:
                self.tblKeys.selectRow(0)
        except ApiError as exc:
            self.lblKeyActionStatus.setText(f"Failed to load keys: {exc.message}")

    def _refresh_key_combos(self, keys: list[dict[str, Any]]) -> None:
        self.cmbSignKey.clear()
        self.cmbHybridPrivateKey.clear()
        for k in keys:
            if str(k.get("status", "")).lower() == "revoked":
                continue
            label = f"#{k.get('id')} {k.get('algorithm')} ({k.get('key_size_or_curve')})"
            self.cmbSignKey.addItem(label, k)
            self.cmbHybridPrivateKey.addItem(label, k)

    def _selected_key_record(self) -> dict[str, Any] | None:
        row = self.tblKeys.currentRow()
        if row < 0:
            return None
        item = self.tblKeys.item(row, 0)
        if item is not None:
            data = item.data(Qt.UserRole)
            if isinstance(data, dict):
                return data
        if row < len(self._keys_cache):
            return self._keys_cache[row]
        return None

    def _on_key_selected(self) -> None:
        rec = self._selected_key_record()
        if not rec:
            self.lblFingerprint.setText("SHA-256 Fingerprint: -")
            self.txtPublicKeyPem.clear()
            return
        self.lblFingerprint.setText(
            f"SHA-256 Fingerprint: {rec.get('fingerprint') or '-'}"
        )
        self.txtPublicKeyPem.setPlainText(str(rec.get("public_key_pem") or ""))

    def _resolve_session_private_pem(self, key_rec: dict[str, Any] | None) -> str | None:
        if isinstance(key_rec, dict) and key_rec.get("id") is not None:
            pem = self._session_private_keys.get(int(key_rec["id"]))
            if pem:
                return pem
        return self._last_imported_private_pem

    def _handle_generate_key(self) -> None:
        algo = self.cmbKeyAlgo.currentText()
        size_or_curve = self.cmbKeySize.currentText()
        try:
            created = self.api_client.generate_key(algo, size_or_curve)
            rec = created.get("key_record") or {}
            priv_pem = created.get("private_key_pem")
            if rec.get("id") is not None and priv_pem:
                self._session_private_keys[int(rec["id"])] = str(priv_pem)
            self.lblKeyActionStatus.setText(
                f"Generated {algo} ({size_or_curve}) key. Fingerprint: {created.get('fingerprint', '-')}"
            )
            self.refresh_data()
        except ApiError as exc:
            self.lblKeyActionStatus.setText(f"Key generation failed: {exc.message}")

    def _handle_revoke_key(self) -> None:
        rec = self._selected_key_record()
        if not rec or rec.get("id") is None:
            self.lblKeyActionStatus.setText("Select a key row first.")
            return
        try:
            self.api_client.revoke_key(rec["id"])
            self.lblKeyActionStatus.setText(f"Revoked key #{rec['id']}.")
            self.refresh_data()
        except ApiError as exc:
            self.lblKeyActionStatus.setText(f"Revoke failed: {exc.message}")

    def _handle_export_key(self) -> None:
        rec = self._selected_key_record()
        passphrase = self.txtKeyPassphrase.text()
        if not rec or rec.get("id") is None:
            self.lblKeyActionStatus.setText("Select a key row to export.")
            return
        if not passphrase:
            self.lblKeyActionStatus.setText(
                "Enter a key passphrase before exporting private key."
            )
            return
        save_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Passphrase-Protected Private Key",
            f"vault_key_{rec['id']}.json",
            "JSON Key Files (*.json);;All Files (*)",
        )
        if not save_path:
            return
        try:
            priv_pem = self._resolve_session_private_pem(rec)
            exported = self.api_client.export_key(
                rec["id"], passphrase, private_key_pem=priv_pem
            )
            Path(save_path).write_text(
                json.dumps(exported, indent=2), encoding="utf-8"
            )
            self.lblKeyActionStatus.setText(
                f"Exported encrypted private key to {save_path}."
            )
        except (ApiError, OSError) as exc:
            self.lblKeyActionStatus.setText(f"Export failed: {exc}")

    def _handle_import_key(self) -> None:
        passphrase = self.txtKeyPassphrase.text()
        if not passphrase:
            self.lblKeyActionStatus.setText(
                "Enter the key passphrase to unlock the private key file."
            )
            return
        open_path, _ = QFileDialog.getOpenFileName(
            self,
            "Import Passphrase-Protected Private Key",
            "",
            "JSON Key Files (*.json);;All Files (*)",
        )
        if not open_path:
            return
        try:
            payload = json.loads(Path(open_path).read_text(encoding="utf-8"))
            res = self.api_client.import_key(payload, passphrase, register_public=True)
            priv_dict = res.get("private_key") or {}
            priv_pem = priv_dict.get("private_key_pem")
            key_rec = res.get("key_record") or {}
            if priv_pem:
                self._last_imported_private_pem = str(priv_pem)
                if key_rec.get("id") is not None:
                    self._session_private_keys[int(key_rec["id"])] = str(priv_pem)
            self.lblKeyActionStatus.setText(
                f"Imported key from {Path(open_path).name} (status: verified)."
            )
            self.refresh_data()
        except (ApiError, OSError, ValueError) as exc:
            self.lblKeyActionStatus.setText(f"Import failed: {exc}")

    def _handle_browse_sign_file(self) -> None:
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Select File to Sign / Verify", "", "All Files (*)"
        )
        if not file_path:
            return
        self.txtSignFilePath.setText(file_path)
        digest = hashlib.sha256(Path(file_path).read_bytes()).hexdigest()
        self.txtSignData.setPlainText(digest)

    def _set_verify_badge(self, text: str, status: str) -> None:
        self.lblVerifyBadge.setText(text)
        set_dynamic_property(self.lblVerifyBadge, "status", status)

    def _handle_sign_data(self) -> None:
        data_text = self.txtSignData.toPlainText().strip()
        if not data_text:
            self._set_verify_badge("NO INPUT DATA", "invalid")
            return
        key_rec = self.cmbSignKey.currentData() or {}
        key_id = key_rec.get("id") if isinstance(key_rec, dict) else None
        algo = (
            str(key_rec.get("algorithm") or "RSA")
            if isinstance(key_rec, dict)
            else "RSA"
        )
        priv_pem = self._resolve_session_private_pem(
            key_rec if isinstance(key_rec, dict) else None
        )
        try:
            res = self.api_client.sign_data(
                data_text,
                algorithm=algo,
                key_id=key_id,
                private_key=priv_pem,
            )
            sig = res.get("signature_b64") or res.get("signature") or ""
            self.txtSignatureB64.setPlainText(str(sig))
            self._set_verify_badge("SIGNED (READY TO VERIFY)", "neutral")
        except ApiError as exc:
            self._set_verify_badge(f"SIGN ERROR: {exc.message}", "invalid")

    def _handle_verify_data(self) -> None:
        data_text = self.txtSignData.toPlainText().strip()
        sig_b64 = self.txtSignatureB64.toPlainText().strip()
        if not data_text or not sig_b64:
            self._set_verify_badge("MISSING DATA OR SIGNATURE", "invalid")
            return
        key_rec = self.cmbSignKey.currentData() or {}
        key_id = key_rec.get("id") if isinstance(key_rec, dict) else None
        algo = (
            str(key_rec.get("algorithm") or "RSA")
            if isinstance(key_rec, dict)
            else "RSA"
        )
        pub_key = (
            key_rec.get("public_key_pem") if isinstance(key_rec, dict) else None
        )
        try:
            res = self.api_client.verify_data(
                data_text,
                sig_b64,
                algorithm=algo,
                key_id=key_id,
                public_key=pub_key,
            )
            valid = bool(res.get("valid", res.get("verified", False)))
            if valid:
                self._set_verify_badge("VALID SIGNATURE", "valid")
            else:
                self._set_verify_badge("INVALID SIGNATURE", "invalid")
        except ApiError as exc:
            self._set_verify_badge(f"INVALID ({exc.message})", "invalid")

    def _handle_lookup_recipient(self) -> None:
        username = self.txtRecipientUsername.text().strip()
        if not username:
            self.lblHybridStatus.setText("Enter a recipient username first.")
            return
        try:
            res = self.api_client.get_user_public_key(username)
            pub_pem = res.get("public_key_pem") or ""
            algo = str(res.get("algorithm") or "RSA").upper()
            self.txtRecipientPubPem.setPlainText(pub_pem)
            idx = self.cmbHybridScheme.findText(algo)
            if idx >= 0:
                self.cmbHybridScheme.setCurrentIndex(idx)
            self.lblHybridStatus.setText(
                f"Loaded public key for '{username}' ({algo}, fp={res.get('fingerprint', '-')})."
            )
        except ApiError as exc:
            self.lblHybridStatus.setText(f"Public key lookup failed: {exc.message}")

    def _handle_browse_hybrid_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select File for Hybrid Encryption", "", "All Files (*)"
        )
        if not path:
            return
        self.txtHybridFilePath.setText(path)
        raw = Path(path).read_bytes()
        try:
            self.txtHybridPlaintext.setPlainText(raw.decode("utf-8"))
        except UnicodeDecodeError:
            self.txtHybridPlaintext.setPlainText(
                f"__B64__:{base64.b64encode(raw).decode('ascii')}"
            )

    def _handle_hybrid_encrypt(self) -> None:
        text = self.txtHybridPlaintext.toPlainText()
        if not text:
            self.lblHybridStatus.setText("Enter plaintext or select a file first.")
            return
        if text.startswith("__B64__:"):
            b64_payload = text[len("__B64__:") :].strip()
        else:
            b64_payload = base64.b64encode(text.encode("utf-8")).decode("ascii")

        scheme = self.cmbHybridScheme.currentText()
        pub_pem = self.txtRecipientPubPem.toPlainText().strip() or None
        recipient = self.txtRecipientUsername.text().strip() or None
        try:
            res = self.api_client.hybrid_encrypt(
                b64_payload,
                scheme=scheme,
                recipient_public_key=pub_pem,
                recipient_username=recipient,
            )
            self.txtHybridEnvelope.setPlainText(json.dumps(res, indent=2))
            self.lblHybridStatus.setText(
                f"Hybrid encrypted payload with AES + {scheme} key wrapping."
            )
        except ApiError as exc:
            self.lblHybridStatus.setText(f"Hybrid encrypt failed: {exc.message}")

    def _handle_hybrid_decrypt(self) -> None:
        raw_env = self.txtHybridEnvelope.toPlainText().strip()
        if not raw_env:
            self.lblHybridStatus.setText("Paste or generate a hybrid JSON envelope.")
            return
        try:
            envelope = json.loads(raw_env)
        except ValueError as exc:
            self.lblHybridStatus.setText(f"Invalid envelope JSON: {exc}")
            return

        key_rec = self.cmbHybridPrivateKey.currentData() or {}
        key_id = key_rec.get("id") if isinstance(key_rec, dict) else None
        priv_pem = self._resolve_session_private_pem(
            key_rec if isinstance(key_rec, dict) else None
        )
        try:
            res = self.api_client.hybrid_decrypt(
                envelope, key_id=key_id, private_key=priv_pem
            )
            pt_b64 = res.get("plaintext_b64") or ""
            if pt_b64:
                raw = base64.b64decode(pt_b64)
                try:
                    self.txtHybridPlaintext.setPlainText(raw.decode("utf-8"))
                except UnicodeDecodeError:
                    self.txtHybridPlaintext.setPlainText(f"__B64__:{pt_b64}")
            elif "plaintext" in res:
                self.txtHybridPlaintext.setPlainText(str(res["plaintext"]))
            self.lblHybridStatus.setText("Hybrid decryption succeeded.")
        except ApiError as exc:
            self.lblHybridStatus.setText(f"Hybrid decrypt failed: {exc.message}")

    def _handle_run_benchmark(self) -> None:
        iterations = int(self.spinBenchIterations.value())
        try:
            rows_data = self.api_client.benchmark(iterations)
            table_rows = [
                [
                    r.get("algorithm"),
                    r.get("key_size_bits") or r.get("key_size_or_curve"),
                    f"{float(r.get('keygen_ms', 0.0)):.2f}",
                    f"{float(r.get('sign_ms', 0.0)):.2f}",
                    f"{float(r.get('verify_ms', 0.0)):.2f}",
                ]
                for r in rows_data
            ]
            populate_table(self.tblBenchmark, table_rows)
            equiv = ", ".join(
                f"{r.get('algorithm')}: {r.get('equivalent_security', 'N/A')}"
                for r in rows_data
            )
            self.lblBenchmarkNote.setText(
                f"Benchmark ({iterations} iterations) complete. Security equivalence: {equiv}"
            )
        except ApiError as exc:
            self.lblBenchmarkNote.setText(f"Benchmark error: {exc.message}")
