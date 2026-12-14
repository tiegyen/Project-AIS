"""Authentication, salted PBKDF2 password hashing, Base64 sessions, and lockout (Cau 1).

Owner: Thanh vien 1 (Tai).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import timedelta
from typing import Any

from flask import current_app, has_app_context, request, session
from werkzeug.security import check_password_hash, generate_password_hash

from backend.config import Config
from backend.models.models import AuditLog, SessionToken, User, db, utcnow_naive


class AuthError(ValueError):
    """Domain error carrying HTTP status and machine-readable error_code."""

    def __init__(
        self,
        message: str,
        status_code: int = 400,
        error_code: str = "AUTH_ERROR",
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code


class AuthService:
    """Service handling registration, login, salted hashes, sessions, and lockout."""

    PBKDF2_ITERATIONS = 1_000_000

    def _lockout_settings(self) -> tuple[bool, int, int]:
        """Resolve lockout flags from Flask app config or Config defaults."""
        if has_app_context():
            enabled = bool(
                current_app.config.get(
                    "ENABLE_ACCOUNT_LOCKOUT", Config.ENABLE_ACCOUNT_LOCKOUT
                )
            )
            max_attempts = int(
                current_app.config.get("MAX_FAILED_LOGINS", Config.MAX_FAILED_LOGINS)
            )
            lockout_minutes = int(
                current_app.config.get("LOCKOUT_MINUTES", Config.LOCKOUT_MINUTES)
            )
            return enabled, max(1, max_attempts), max(1, lockout_minutes)
        return (
            Config.ENABLE_ACCOUNT_LOCKOUT,
            max(1, Config.MAX_FAILED_LOGINS),
            max(1, Config.LOCKOUT_MINUTES),
        )

    def _record_audit(
        self,
        user_id: int | None,
        username: str,
        action: str,
        level: str = "INFO",
        ip_address: str = "",
        details: str = "",
    ) -> None:
        """Queue an AuditLog row in the current SQLAlchemy session."""
        entry = AuditLog(
            user_id=user_id,
            username=username or "anonymous",
            action=action,
            level=level,
            ip_address=ip_address,
            details=details,
        )
        db.session.add(entry)

    def hash_password(
        self, password: str, salt: bytes | None = None
    ) -> tuple[str, str]:
        """Hash password with salted PBKDF2-SHA256 and return (stored_hash, salt)."""
        if not password:
            raise AuthError("Password cannot be empty.", 400, "INVALID_INPUT")
        if salt is None:
            full_hash = generate_password_hash(
                password, method="pbkdf2:sha256", salt_length=16
            )
            parts = full_hash.split("$", 2)
            salt_part = parts[1] if len(parts) > 1 else ""
            return full_hash, salt_part

        salt_hex = salt.hex()
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            self.PBKDF2_ITERATIONS,
        ).hex()
        stored = f"pbkdf2_hex:sha256:{self.PBKDF2_ITERATIONS}${salt_hex}${digest}"
        return stored, salt_hex

    def verify_password(
        self, password: str, password_hash: str, salt_hex: str = ""
    ) -> bool:
        """Verify plaintext password against stored salted PBKDF2 hash."""
        if not password or not password_hash:
            return False
        if password_hash.startswith("pbkdf2_hex:"):
            try:
                header, salt_part, expected_hex = password_hash.split("$", 2)
                iterations = int(header.split(":")[2])
                derived = hashlib.pbkdf2_hmac(
                    "sha256",
                    password.encode("utf-8"),
                    bytes.fromhex(salt_part),
                    iterations,
                ).hex()
                return hmac.compare_digest(derived, expected_hex)
            except Exception:
                return False
        if password_hash.startswith("pbkdf2:"):
            return check_password_hash(password_hash, password)
        if salt_hex:
            derived = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                bytes.fromhex(salt_hex),
                self.PBKDF2_ITERATIONS,
            ).hex()
            return hmac.compare_digest(derived, password_hash)
        return False

    def register_user(
        self,
        username: str,
        password: str,
        role: str = "user",
        email: str | None = None,
        ip_address: str = "",
    ) -> dict[str, Any]:
        """Register a new user account and return safe user metadata."""
        clean_username = (username or "").strip()
        if len(clean_username) < 2:
            raise AuthError(
                "Username must be at least 2 characters.", 400, "INVALID_INPUT"
            )
        if not password or len(password) < 4:
            raise AuthError(
                "Password must be at least 4 characters.", 400, "INVALID_INPUT"
            )
        if role not in {"user", "admin"}:
            raise AuthError("Role must be 'user' or 'admin'.", 400, "INVALID_ROLE")

        existing = User.query.filter_by(username=clean_username).first()
        if existing is not None:
            raise AuthError("Username already exists.", 409, "USER_EXISTS")

        pw_hash, _ = self.hash_password(password)
        user = User(
            username=clean_username,
            email=(email or "").strip() or f"{clean_username}@securevault.local",
            password_hash=pw_hash,
            role=role,
            is_active=True,
        )
        db.session.add(user)
        db.session.flush()
        self._record_audit(
            user_id=user.id,
            username=user.username,
            action="USER_REGISTER",
            level="INFO",
            ip_address=ip_address,
            details=f"Registered account with role '{role}'.",
        )
        db.session.commit()
        return user.to_dict()

    def is_account_locked(self, username: str) -> bool:
        """Return True if the account is currently temporarily locked."""
        user = User.query.filter_by(username=(username or "").strip()).first()
        if user is None or user.locked_until is None:
            return False
        now = utcnow_naive()
        if user.locked_until > now:
            return True
        user.unlock()
        db.session.commit()
        return False

    def record_failed_attempt(self, username: str, ip_address: str = "") -> bool:
        """Increment failed login counter and lock account if threshold is reached."""
        user = User.query.filter_by(username=(username or "").strip()).first()
        if user is None:
            return False
        enabled, max_attempts, lockout_minutes = self._lockout_settings()
        user.failed_login_attempts += 1
        now = utcnow_naive()
        locked_now = False
        if enabled and user.failed_login_attempts >= max_attempts:
            user.locked_until = now + timedelta(minutes=lockout_minutes)
            locked_now = True
            self._record_audit(
                user_id=user.id,
                username=user.username,
                action="ACCOUNT_LOCKED",
                level="CRITICAL",
                ip_address=ip_address,
                details=(
                    f"Account locked for {lockout_minutes} minutes after "
                    f"{user.failed_login_attempts} failed attempts."
                ),
            )
        db.session.commit()
        return locked_now

    def create_session(
        self, user_id: int, ttl_hours: int = 24, commit: bool = True
    ) -> str:
        """Create and persist a Base64 session token for user_id."""
        token = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        now = utcnow_naive()
        session_row = SessionToken(
            token=token,
            user_id=user_id,
            expires_at=now + timedelta(hours=ttl_hours),
            is_revoked=False,
        )
        db.session.add(session_row)
        if commit:
            db.session.commit()
        else:
            db.session.flush()
        return token

    def authenticate(
        self, username: str, password: str, ip_address: str = ""
    ) -> dict[str, Any]:
        """Authenticate credentials, enforce lockout rules, and return session info."""
        clean_username = (username or "").strip()
        user = User.query.filter_by(username=clean_username).first()
        if user is None:
            self._record_audit(
                user_id=None,
                username=clean_username or "unknown",
                action="LOGIN_FAILED",
                level="WARNING",
                ip_address=ip_address,
                details="Failed login: unknown username.",
            )
            db.session.commit()
            raise AuthError(
                "Invalid username or password.", 401, "INVALID_CREDENTIALS"
            )

        if not user.is_active:
            self._record_audit(
                user_id=user.id,
                username=user.username,
                action="LOGIN_FAILED",
                level="WARNING",
                ip_address=ip_address,
                details="Blocked login for inactive account.",
            )
            db.session.commit()
            raise AuthError("Account is disabled.", 403, "ACCOUNT_DISABLED")

        enabled, max_attempts, lockout_minutes = self._lockout_settings()
        now = utcnow_naive()
        if enabled and user.locked_until is not None:
            if user.locked_until > now:
                self._record_audit(
                    user_id=user.id,
                    username=user.username,
                    action="ACCOUNT_LOCKED",
                    level="WARNING",
                    ip_address=ip_address,
                    details=f"Blocked login attempt while locked until {user.locked_until.isoformat()}.",
                )
                db.session.commit()
                raise AuthError(
                    f"Account is temporarily locked until {user.locked_until.isoformat()}Z.",
                    423,
                    "ACCOUNT_LOCKED",
                )
            user.unlock()

        if not self.verify_password(password or "", user.password_hash):
            user.failed_login_attempts += 1
            self._record_audit(
                user_id=user.id,
                username=user.username,
                action="LOGIN_FAILED",
                level="WARNING",
                ip_address=ip_address,
                details=f"Invalid password (attempt {user.failed_login_attempts}/{max_attempts}).",
            )
            if enabled and user.failed_login_attempts >= max_attempts:
                user.locked_until = now + timedelta(minutes=lockout_minutes)
                self._record_audit(
                    user_id=user.id,
                    username=user.username,
                    action="ACCOUNT_LOCKED",
                    level="CRITICAL",
                    ip_address=ip_address,
                    details=(
                        f"Account locked for {lockout_minutes} minutes after "
                        f"{user.failed_login_attempts} failed attempts."
                    ),
                )
                db.session.commit()
                raise AuthError(
                    f"Account locked for {lockout_minutes} minutes due to repeated failed logins.",
                    423,
                    "ACCOUNT_LOCKED",
                )
            db.session.commit()
            raise AuthError(
                "Invalid username or password.", 401, "INVALID_CREDENTIALS"
            )

        user.unlock()
        token = self.create_session(user.id, commit=False)
        session_row = SessionToken.query.filter_by(token=token).first()
        self._record_audit(
            user_id=user.id,
            username=user.username,
            action="LOGIN_SUCCESS",
            level="INFO",
            ip_address=ip_address,
            details="User authenticated successfully.",
        )
        db.session.commit()
        return {
            "token": token,
            "expires_at": (
                session_row.expires_at.isoformat() if session_row else None
            ),
            "user": user.to_dict(),
        }

    def validate_session(self, token: str) -> dict[str, Any] | None:
        """Validate Base64 session token and return user session payload or None."""
        if not token:
            return None
        session_row = SessionToken.query.filter_by(token=token).first()
        if session_row is None or not session_row.is_valid():
            return None
        user = session_row.user
        return {
            "user_id": user.id,
            "username": user.username,
            "role": user.role,
            "email": user.email or "",
            "token": token,
            "expires_at": session_row.expires_at.isoformat(),
            "user": user.to_dict(),
        }

    def revoke_session(self, token: str, ip_address: str = "") -> bool:
        """Invalidate an active session token on logout."""
        if not token:
            return False
        session_row = SessionToken.query.filter_by(token=token).first()
        if session_row is None:
            return False
        session_row.is_revoked = True
        username = session_row.user.username if session_row.user else "unknown"
        self._record_audit(
            user_id=session_row.user_id,
            username=username,
            action="LOGOUT",
            level="INFO",
            ip_address=ip_address,
            details="Session token revoked on logout.",
        )
        db.session.commit()
        return True

    def list_users(self, search: str = "") -> list[dict[str, Any]]:
        """List all users, optionally filtered by username or email."""
        query = User.query.order_by(User.id.asc())
        clean_search = (search or "").strip().lower()
        users = query.all()
        if clean_search:
            users = [
                u
                for u in users
                if clean_search in u.username.lower()
                or clean_search in (u.email or "").lower()
            ]
        return [u.to_dict() for u in users]

    def get_user_by_id(self, user_id: int) -> User | None:
        """Fetch User model by primary key."""
        return db.session.get(User, user_id)

    def get_user_by_username(self, username: str) -> User | None:
        """Fetch User model by username."""
        return User.query.filter_by(username=(username or "").strip()).first()

    def unlock_user(
        self,
        user_id: int,
        actor: User | None = None,
        ip_address: str = "",
    ) -> dict[str, Any]:
        """Clear lockout state on a user account."""
        return self.update_user(
            user_id=user_id,
            unlock=True,
            actor=actor,
            ip_address=ip_address,
        )

    def update_user(
        self,
        user_id: int,
        role: str | None = None,
        is_active: bool | None = None,
        unlock: bool = False,
        actor: User | None = None,
        ip_address: str = "",
    ) -> dict[str, Any]:
        """Admin helper to update user role, active status, or clear lockout."""
        user = db.session.get(User, user_id)
        if user is None:
            raise AuthError("User not found.", 404, "USER_NOT_FOUND")

        changes: list[str] = []
        if role is not None:
            if role not in {"user", "admin"}:
                raise AuthError("Role must be 'user' or 'admin'.", 400, "INVALID_ROLE")
            if user.role != role:
                user.role = role
                changes.append(f"role={role}")
        if is_active is not None and user.is_active != bool(is_active):
            user.is_active = bool(is_active)
            changes.append(f"is_active={user.is_active}")
        if unlock:
            user.unlock()
            changes.append("unlocked=True")

        actor_name = actor.username if actor else "system"
        actor_id = actor.id if actor else None
        self._record_audit(
            user_id=actor_id,
            username=actor_name,
            action="ADMIN_USER_UPDATE",
            level="INFO",
            ip_address=ip_address,
            details=f"Updated user '{user.username}': {', '.join(changes) or 'no-op'}.",
        )
        db.session.commit()
        return user.to_dict()

    @staticmethod
    def extract_token_from_request() -> str | None:
        """Extract auth token from Bearer Authorization header or Flask session."""
        if not has_app_context():
            return None
        auth_header = request.headers.get("Authorization", "").strip()
        if auth_header.lower().startswith("bearer "):
            bearer_token = auth_header[7:].strip()
            if bearer_token:
                return bearer_token
        session_token = session.get("auth_token")
        if isinstance(session_token, str) and session_token.strip():
            return session_token.strip()
        return None
