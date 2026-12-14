"""Authentication, salted password hashing, and session management (Cau 1).

Owner: Thanh vien 1 (Tai).
"""

from __future__ import annotations

from typing import Any


class AuthService:
    """Service handling registration, login, salted hashes, sessions, and lockout."""

    def hash_password(
        self, password: str, salt: bytes | None = None
    ) -> tuple[str, str]:
        """Hash password with a random or provided salt and return (hash_hex, salt_hex)."""
        raise NotImplementedError("TODO: implement salted password hashing")

    def verify_password(
        self, password: str, password_hash: str, salt_hex: str
    ) -> bool:
        """Verify plaintext password against stored hash and hex salt."""
        raise NotImplementedError("TODO: implement password verification")

    def register_user(
        self, username: str, password: str, role: str = "user"
    ) -> dict[str, Any]:
        """Register a new user account and return safe user metadata."""
        raise NotImplementedError("TODO: implement user registration")

    def authenticate(
        self, username: str, password: str, ip_address: str = ""
    ) -> dict[str, Any]:
        """Authenticate credentials, enforce lockout rules, and return session info."""
        raise NotImplementedError("TODO: implement login authentication")

    def is_account_locked(self, username: str) -> bool:
        """Return True if the account is currently temporarily locked."""
        raise NotImplementedError("TODO: implement lockout check")

    def record_failed_attempt(self, username: str) -> None:
        """Record a failed login attempt and lock account after threshold."""
        raise NotImplementedError("TODO: implement failed login tracking")

    def create_session(self, user_id: int) -> str:
        """Create and persist a new session token for user_id."""
        raise NotImplementedError("TODO: implement session creation")

    def validate_session(self, token: str) -> dict[str, Any] | None:
        """Validate session token and return user session payload or None."""
        raise NotImplementedError("TODO: implement session validation")

    def revoke_session(self, token: str) -> None:
        """Invalidate an active session token on logout."""
        raise NotImplementedError("TODO: implement session revocation")
