"""Main application window with sidebar navigation and 4 security views."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt5 import uic
from PyQt5.QtCore import pyqtSignal
from PyQt5.QtWidgets import QButtonGroup, QMainWindow, QWidget

from desktop_app.services.api_client import ApiClient
from desktop_app.ui.ui_helpers import set_dynamic_property
from desktop_app.ui.views.cipher_lab_view import CipherLabView
from desktop_app.ui.views.file_transfer_view import FileTransferView
from desktop_app.ui.views.key_crypto_view import KeyCryptoView
from desktop_app.ui.views.stego_view import StegoView

PAGE_TITLES: tuple[str, ...] = (
    "1. Classical Cipher Lab (Cau 1)",
    "2. RSA / ECC Keys & Hybrid Crypto (Cau 2)",
    "3. WebSocket File Transfer & Zero-Knowledge Share (Cau 3)",
    "4. PNG LSB Steganography & Base64 (Cau 4)",
)


class MainWindow(QMainWindow):
    """Primary Secure File Vault desktop shell housing 4 stacked views."""

    logout_requested = pyqtSignal()

    def __init__(
        self,
        api_client: ApiClient | None = None,
        user_info: dict[str, Any] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.api_client = api_client or ApiClient()
        ui_path = Path(__file__).resolve().parent / "designer" / "main_window.ui"
        uic.loadUi(str(ui_path), self)

        # Clear any placeholder pages if any, then add our 4 views
        while self.stackedViews.count() > 0:
            widget = self.stackedViews.widget(0)
            self.stackedViews.removeWidget(widget)
            if widget is not None:
                widget.deleteLater()

        self.cipher_view = CipherLabView(self.api_client, self)
        self.key_crypto_view = KeyCryptoView(self.api_client, self)
        self.file_transfer_view = FileTransferView(self.api_client, self)
        self.stego_view = StegoView(self.api_client, self)

        self.stackedViews.addWidget(self.cipher_view)
        self.stackedViews.addWidget(self.key_crypto_view)
        self.stackedViews.addWidget(self.file_transfer_view)
        self.stackedViews.addWidget(self.stego_view)

        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        nav_buttons = (
            self.btnNavCipher,
            self.btnNavCrypto,
            self.btnNavTransfer,
            self.btnNavStego,
        )
        for idx, btn in enumerate(nav_buttons):
            self._nav_group.addButton(btn, idx)

        self._nav_group.buttonClicked[int].connect(self.switch_page)
        self.btnLogout.clicked.connect(self._handle_logout)

        self.update_session_info(user_info or self.api_client.current_user or {})
        self.switch_page(0)

    def update_session_info(self, user_info: dict[str, Any]) -> None:
        """Update sidebar/topbar user identity and HTTP/HTTPS protocol badges."""
        username = str(user_info.get("username") or "guest")
        role = str(user_info.get("role") or "user")
        self.lblSidebarUser.setText(f"User: {username}")
        self.lblSidebarRole.setText(f"Role: {role}")
        self.lblTopUser.setText(f"{username} ({role})")

        is_tls = self.api_client.is_https
        self.lblProtocolBadge.setText("HTTPS TLS" if is_tls else "HTTP")
        set_dynamic_property(
            self.lblProtocolBadge, "badge", "https" if is_tls else "http"
        )
        self.lblWsBadge.setText(f"WS: {self.api_client.ws_url}")
        self.statusbar.showMessage(
            f"Connected to {self.api_client.base_url} | WS: {self.api_client.ws_url}"
        )

    def switch_page(self, index: int) -> None:
        """Switch stacked view and refresh view data when authenticated."""
        if 0 <= index < self.stackedViews.count():
            self.stackedViews.setCurrentIndex(index)
            self.lblPageTitle.setText(PAGE_TITLES[index])
            btn = self._nav_group.button(index)
            if btn is not None and not btn.isChecked():
                btn.setChecked(True)
            if self.api_client.token:
                if index == 1:
                    self.key_crypto_view.refresh_data()
                elif index == 2:
                    self.file_transfer_view.refresh_data()

    def _handle_logout(self) -> None:
        try:
            self.api_client.logout()
        finally:
            self.logout_requested.emit()
