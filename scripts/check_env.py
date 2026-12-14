"""Environment verification script for the 5-member Secure File Vault team."""

from __future__ import annotations

import importlib
import importlib.metadata
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

REQUIRED_MODULES: list[tuple[str, str]] = [
    ("Flask", "flask"),
    ("Flask-SQLAlchemy", "flask_sqlalchemy"),
    ("python-dotenv", "dotenv"),
    ("Werkzeug", "werkzeug"),
    ("PyQt5", "PyQt5"),
    ("requests", "requests"),
    ("websockets", "websockets"),
    ("cryptography", "cryptography"),
    ("Pillow", "PIL"),
    ("psutil", "psutil"),
    ("Flask-Limiter", "flask_limiter"),
    ("scapy", "scapy"),
    ("pytest", "pytest"),
]


def check_python_version() -> tuple[str, str, str]:
    """Verify Python interpreter version is 3.11 or 3.12."""
    major, minor, micro = sys.version_info[:3]
    is_supported = (3, 11) <= (major, minor) <= (3, 12)
    status = "PASS" if is_supported else "FAIL"
    detail = f"Python {major}.{minor}.{micro} (supported: 3.11-3.12)"
    return ("Python Version", status, detail)


def check_virtualenv() -> tuple[str, str, str]:
    """Verify the script is running inside an activated virtual environment."""
    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix) or bool(
        os.environ.get("VIRTUAL_ENV")
    )
    if in_venv:
        venv_path = os.environ.get("VIRTUAL_ENV") or sys.prefix
        return ("Virtualenv (.venv)", "PASS", venv_path)
    return (
        "Virtualenv (.venv)",
        "FAIL",
        "Not active (activate .venv before running pip or app)",
    )


def check_env_file() -> tuple[str, str, str]:
    """Verify local .env file exists at repository root."""
    env_path = BASE_DIR / ".env"
    if env_path.is_file():
        return (".env File", "PASS", str(env_path))
    return (".env File", "FAIL", "Missing .env (copy .env.example to .env)")


def check_module(display_name: str, import_name: str) -> tuple[str, str, str]:
    """Try importing a required module and resolve its installed version."""
    try:
        module = importlib.import_module(import_name)
    except Exception as exc:
        return (
            f"Pkg: {display_name}",
            "FAIL",
            f"{type(exc).__name__}: {exc}",
        )

    try:
        version = importlib.metadata.version(display_name)
    except importlib.metadata.PackageNotFoundError:
        version = str(getattr(module, "__version__", "installed"))

    return (f"Pkg: {display_name}", "PASS", f"v{version}")


def print_report(rows: list[tuple[str, str, str]]) -> None:
    """Print an ASCII PASS/FAIL summary table for all environment checks."""
    check_w = max(len("Check"), *(len(r[0]) for r in rows))
    status_w = max(len("Status"), *(len(r[1]) for r in rows))
    detail_w = max(len("Detail"), *(min(len(r[2]), 60) for r in rows))

    border = f"+-{'-' * check_w}-+-{'-' * status_w}-+-{'-' * detail_w}-+"
    print(border)
    print(
        f"| {'Check':<{check_w}} | {'Status':<{status_w}} | {'Detail':<{detail_w}} |"
    )
    print(border)

    for check_name, status, detail in rows:
        truncated = detail if len(detail) <= detail_w else detail[: detail_w - 3] + "..."
        print(
            f"| {check_name:<{check_w}} | {status:<{status_w}} | {truncated:<{detail_w}} |"
        )
    print(border)

    passed = sum(1 for _, status, _ in rows if status == "PASS")
    failed = len(rows) - passed
    print(f"Summary: Passed {passed}/{len(rows)} | Failed {failed}/{len(rows)}")
    if failed > 0:
        print("Fix hints: activate .venv, copy .env.example -> .env, run 'pip install -r requirements.txt'")


def main() -> int:
    """Run all environment checks and return 0 when all pass, else 1."""
    rows: list[tuple[str, str, str]] = [
        check_python_version(),
        check_virtualenv(),
        check_env_file(),
    ]
    for display_name, import_name in REQUIRED_MODULES:
        rows.append(check_module(display_name, import_name))

    print_report(rows)
    return 0 if all(status == "PASS" for _, status, _ in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
