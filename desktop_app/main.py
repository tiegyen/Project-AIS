"""Entry point for the Secure File Vault PyQt5 Desktop Application."""

from __future__ import annotations

import sys
from pathlib import Path

from PyQt5.QtWidgets import QApplication

from desktop_app.services.api_client import ApiClient
from desktop_app.ui.login_window import LoginWindow
from desktop_app.ui.main_window import MainWindow


def load_stylesheet(app: QApplication) -> None:
    """Load the Dark Navy Cybersecurity Vault QSS stylesheet."""
    qss_path = Path(__file__).resolve().parent / "ui" / "styles.qss"
    if qss_path.is_file():
        app.setStyleSheet(qss_path.read_text(encoding="utf-8"))


def main() -> int:
    """Launch QApplication with LoginWindow -> MainWindow workflow."""
    app = QApplication(sys.argv)
    app.setApplicationName("Secure File Vault")
    load_stylesheet(app)

    api_client = ApiClient()
    login_win = LoginWindow(api_client=api_client)
    main_holder: dict[str, MainWindow | None] = {"window": None}

    def on_login_succeeded(payload: dict) -> None:
        user_info = payload.get("user") or api_client.current_user or {}
        main_win = MainWindow(api_client=api_client, user_info=user_info)

        def on_logout() -> None:
            main_win.close()
            main_holder["window"] = None
            login_win.reset_inputs()
            login_win.show()

        main_win.logout_requested.connect(on_logout)
        main_holder["window"] = main_win
        login_win.hide()
        main_win.show()

    login_win.login_succeeded.connect(on_login_succeeded)
    login_win.show()
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
