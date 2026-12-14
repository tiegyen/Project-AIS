"""Login and Registration window for Secure File Vault Desktop."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PyQt5 import uic
from PyQt5.QtCore import pyqtSignal
from PyQt5.QtWidgets import QLineEdit, QWidget

from desktop_app import config
from desktop_app.services.api_client import ApiClient, ApiError
from desktop_app.ui.ui_helpers import (
    clear_alert_label,
    set_dynamic_property,
    show_alert_label,
)


class LoginWindow(QWidget):
    """Authentication window with Login/Register tabs and HTTP 423 lockout alerts."""

    login_succeeded = pyqtSignal(dict)

    def __init__(
        self,
        api_client: ApiClient | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.api_client = api_client or ApiClient()
        ui_path = Path(__file__).resolve().parent / "designer" / "login_window.ui"
        uic.loadUi(str(ui_path), self)

        clear_alert_label(self.lblAuthAlert)
        self.txtServerUrl.setText(self.api_client.base_url)
        self.chkVerifySsl.setChecked(self.api_client.verify_ssl)
        self._update_protocol_badge()

        self.chkShowLoginPassword.toggled.connect(self._toggle_login_password)
        self.txtServerUrl.textChanged.connect(self._update_protocol_badge)
        self.btnLogin.clicked.connect(self._handle_login)
        self.txtLoginPassword.returnPressed.connect(self._handle_login)
        self.txtLoginUsername.returnPressed.connect(self._handle_login)
        self.btnRegister.clicked.connect(self._handle_register)
        self.txtRegConfirm.returnPressed.connect(self._handle_register)

    def _toggle_login_password(self, checked: bool) -> None:
        self.txtLoginPassword.setEchoMode(
            QLineEdit.Normal if checked else QLineEdit.Password
        )

    def _update_protocol_badge(self) -> None:
        url = self.txtServerUrl.text().strip() or config.API_BASE_URL
        is_tls = url.lower().startswith("https://")
        self.lblLoginProtocolBadge.setText("HTTPS TLS" if is_tls else "HTTP")
        set_dynamic_property(
            self.lblLoginProtocolBadge, "badge", "https" if is_tls else "http"
        )

    def _apply_connection_settings(self) -> None:
        url = self.txtServerUrl.text().strip() or config.API_BASE_URL
        self.api_client.set_connection_options(
            base_url=url,
            verify_ssl=self.chkVerifySsl.isChecked(),
        )

    def reset_inputs(self) -> None:
        """Clear sensitive password fields and alerts after logout."""
        self.txtLoginPassword.clear()
        self.txtRegPassword.clear()
        self.txtRegConfirm.clear()
        clear_alert_label(self.lblAuthAlert)

    def _handle_login(self) -> None:
        username = self.txtLoginUsername.text().strip()
        password = self.txtLoginPassword.text()
        if not username or not password:
            show_alert_label(
                self.lblAuthAlert,
                "Please enter both username and password.",
                level="danger",
            )
            return

        self._apply_connection_settings()
        self.btnLogin.setEnabled(False)
        clear_alert_label(self.lblAuthAlert)
        try:
            payload = self.api_client.login(username, password)
            self.login_succeeded.emit(payload)
        except ApiError as exc:
            if exc.status_code == 423 or exc.error_code == "ACCOUNT_LOCKED":
                show_alert_label(
                    self.lblAuthAlert,
                    f"ACCOUNT LOCKED (HTTP 423): {exc.message} "
                    "Too many failed login attempts. Wait for lockout expiry or ask an admin to unlock.",
                    level="danger",
                )
            else:
                show_alert_label(
                    self.lblAuthAlert,
                    f"Sign in failed: {exc.message}",
                    level="danger",
                )
        finally:
            self.btnLogin.setEnabled(True)

    def _handle_register(self) -> None:
        username = self.txtRegUsername.text().strip()
        email = self.txtRegEmail.text().strip()
        password = self.txtRegPassword.text()
        confirm = self.txtRegConfirm.text()

        if not username or not email or not password:
            show_alert_label(
                self.lblAuthAlert,
                "Username, email, and password are required.",
                level="danger",
            )
            return
        if password != confirm:
            show_alert_label(
                self.lblAuthAlert,
                "Passwords do not match.",
                level="danger",
            )
            return

        self._apply_connection_settings()
        self.btnRegister.setEnabled(False)
        clear_alert_label(self.lblAuthAlert)
        try:
            self.api_client.register(username, email, password)
            show_alert_label(
                self.lblAuthAlert,
                f"Account '{username}' created. You can now sign in.",
                level="success",
            )
            self.txtLoginUsername.setText(username)
            self.txtLoginPassword.clear()
            self.tabAuth.setCurrentIndex(0)
        except ApiError as exc:
            show_alert_label(
                self.lblAuthAlert,
                f"Registration failed: {exc.message}",
                level="danger",
            )
        finally:
            self.btnRegister.setEnabled(True)
