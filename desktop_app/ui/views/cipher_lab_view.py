"""Classical Cipher Lab view (Cau 1: 5 ciphers, frequency chart, Caesar crack)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt5 import uic
from PyQt5.QtGui import QColor
from PyQt5.QtWidgets import QWidget

from desktop_app.services.api_client import ApiClient, ApiError
from desktop_app.ui.ui_helpers import populate_table
from desktop_app.ui.views.frequency_chart_widget import FrequencyChartWidget

CIPHER_SPECS: list[tuple[str, str, str, str]] = [
    ("caesar", "Caesar Cipher (Shift)", "3", "Integer shift, e.g. 3 or 13"),
    ("vigenere", "Vigenere Cipher (Polyalphabetic)", "SECRET", "Alphabetic keyword, e.g. SECRET"),
    ("rail_fence", "Rail Fence Cipher (Zigzag)", "3", "Number of rails >= 2, e.g. 3"),
    ("playfair", "Playfair Cipher (5x5 Digraph)", "MONARCHY", "Keyword for 5x5 matrix, e.g. MONARCHY"),
    ("transposition", "Columnar Transposition", "ZEBRA", "Column keyword or permutation, e.g. ZEBRA"),
]

SECURITY_ASSESSMENT_HTML = """
<h3>Security Assessment of Classical Ciphers</h3>
<p>Classical ciphers are included for cryptography education and cryptanalysis practice.
They are <b>NOT secure</b> for real-world confidentiality:</p>
<ul>
  <li><b>Tiny Keyspace (Brute-Forceable):</b> Caesar only has 25 non-trivial shifts and Rail Fence is bounded by message length. An attacker can test every key in milliseconds.</li>
  <li><b>Frequency &amp; Statistical Leakage:</b> Monoalphabetic substitution preserves English letter frequencies (E, T, A, O, I, N). Even Vigenere leaks its key length via Index of Coincidence and Kasiski examination.</li>
  <li><b>Weak Diffusion &amp; No Integrity:</b> Playfair and Columnar Transposition lack avalanche diffusion and provide zero authentication (MAC/AEAD) against tampering.</li>
  <li><b>Modern Replacement in Secure File Vault:</b> Production vault data uses <b>AES-256-GCM</b> authenticated encryption with <b>ECDH / RSA-OAEP</b> key wrapping and <b>SHA-256 + RSA/ECDSA</b> digital signatures.</li>
</ul>
"""


class CipherLabView(QWidget):
    """View for Cau 1 classical cipher operations and cryptanalysis."""

    def __init__(
        self,
        api_client: ApiClient | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.api_client = api_client or ApiClient()
        ui_path = (
            Path(__file__).resolve().parent.parent / "designer" / "cipher_lab_view.ui"
        )
        uic.loadUi(str(ui_path), self)

        # Embed QPainter FrequencyChartWidget programmatically into placeholder layout
        self.freq_chart = FrequencyChartWidget(self)
        self.freqChartLayout.addWidget(self.freq_chart)

        for key, label, _, _ in CIPHER_SPECS:
            self.cmbCipherAlgo.addItem(label, key)

        self.txtSecurityNote.setHtml(SECURITY_ASSESSMENT_HTML)
        self.txtCipherInput.setPlainText(
            "SECURE FILE VAULT PROTECTS DATA WITH CRYPTOGRAPHY"
        )
        self._on_algorithm_changed(0)

        self.cmbCipherAlgo.currentIndexChanged.connect(self._on_algorithm_changed)
        self.btnCipherEncrypt.clicked.connect(self._handle_encrypt)
        self.btnCipherDecrypt.clicked.connect(self._handle_decrypt)
        self.btnSwapTexts.clicked.connect(self._handle_swap)
        self.btnAnalyzeFreq.clicked.connect(self._handle_frequency)
        self.btnCaesarCrack.clicked.connect(self._handle_caesar_crack)

    def _on_algorithm_changed(self, index: int) -> None:
        if 0 <= index < len(CIPHER_SPECS):
            _, _, default_key, hint = CIPHER_SPECS[index]
            self.txtCipherKey.setPlaceholderText(hint)
            if not self.txtCipherKey.text().strip() or self.txtCipherKey.text().strip() in {
                spec[2] for spec in CIPHER_SPECS
            }:
                self.txtCipherKey.setText(default_key)

    def _selected_algorithm(self) -> str:
        return str(self.cmbCipherAlgo.currentData() or "caesar")

    def _parse_key_for_algo(self, algo: str) -> Any:
        raw = self.txtCipherKey.text().strip()
        if algo in {"caesar", "rail_fence"}:
            try:
                return int(raw)
            except ValueError:
                return raw
        return raw

    def _handle_encrypt(self) -> None:
        algo = self._selected_algorithm()
        text = self.txtCipherInput.toPlainText()
        if not text:
            self.lblCipherStatus.setText("Enter input text before encrypting.")
            return
        try:
            res = self.api_client.cipher_encrypt(algo, text, self._parse_key_for_algo(algo))
            output = res.get("result") or res.get("ciphertext") or res.get("output") or ""
            self.txtCipherOutput.setPlainText(str(output))
            self.lblCipherStatus.setText(f"Encrypted with {algo}.")
        except ApiError as exc:
            self.lblCipherStatus.setText(f"Encrypt error: {exc.message}")

    def _handle_decrypt(self) -> None:
        algo = self._selected_algorithm()
        text = self.txtCipherInput.toPlainText()
        if not text:
            self.lblCipherStatus.setText("Enter input text before decrypting.")
            return
        try:
            res = self.api_client.cipher_decrypt(algo, text, self._parse_key_for_algo(algo))
            output = res.get("result") or res.get("plaintext") or res.get("output") or ""
            self.txtCipherOutput.setPlainText(str(output))
            self.lblCipherStatus.setText(f"Decrypted with {algo}.")
        except ApiError as exc:
            self.lblCipherStatus.setText(f"Decrypt error: {exc.message}")

    def _handle_swap(self) -> None:
        out_text = self.txtCipherOutput.toPlainText()
        if out_text:
            self.txtCipherInput.setPlainText(out_text)
            self.lblCipherStatus.setText("Moved output text into input box.")

    def _handle_frequency(self) -> None:
        text = (
            self.txtCipherOutput.toPlainText().strip()
            or self.txtCipherInput.toPlainText().strip()
        )
        if not text:
            self.lblCipherStatus.setText("Provide text to analyze letter frequency.")
            return
        try:
            res = self.api_client.cipher_frequency(text)
            self.freq_chart.set_frequency_data(res)
            self.tabCipherAnalysis.setCurrentIndex(0)
            total = res.get("total_letters", 0)
            freqs = res.get("frequencies") or []
            top = max(freqs, key=lambda item: float(item.get("percent", 0.0)), default=None)
            top_txt = (
                f"Top letter: {top['char']} ({top['percent']:.2f}%)"
                if isinstance(top, dict) and top.get("char")
                else "Top letter: -"
            )
            self.lblFreqSummary.setText(
                f"Analyzed {total} alphabetic characters. {top_txt}"
            )
            self.lblCipherStatus.setText("Letter frequency analysis updated.")
        except ApiError as exc:
            self.lblCipherStatus.setText(f"Frequency analysis error: {exc.message}")

    def _handle_caesar_crack(self) -> None:
        text = (
            self.txtCipherOutput.toPlainText().strip()
            or self.txtCipherInput.toPlainText().strip()
        )
        if not text:
            self.lblCipherStatus.setText("Provide Caesar ciphertext to brute-force.")
            return
        try:
            res = self.api_client.caesar_crack(text)
            candidates = res.get("candidates") or res.get("results") or []
            rows: list[list[Any]] = []
            best_row = 0
            best_score = -1.0
            for idx, item in enumerate(candidates):
                shift = item.get("shift", idx + 1)
                score = float(item.get("score", 0.0))
                plaintext = item.get("plaintext") or item.get("text") or ""
                if score > best_score:
                    best_score = score
                    best_row = idx
                rows.append([shift, f"{score:.2f}", plaintext])

            populate_table(self.tblCaesarCrack, rows)
            if rows:
                for col in range(self.tblCaesarCrack.columnCount()):
                    cell = self.tblCaesarCrack.item(best_row, col)
                    if cell is not None:
                        cell.setBackground(QColor(34, 197, 94, 55))
                self.tblCaesarCrack.selectRow(best_row)
            self.tabCipherAnalysis.setCurrentIndex(1)
            self.lblCipherStatus.setText(
                f"Tested {len(rows)} Caesar shifts; top candidate highlighted."
            )
        except ApiError as exc:
            self.lblCipherStatus.setText(f"Caesar crack error: {exc.message}")
