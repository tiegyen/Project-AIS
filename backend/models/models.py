"""SQLAlchemy OOP models and database initialization for Secure File Vault."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash

db = SQLAlchemy()


def utcnow_naive() -> datetime:
    """Return current UTC timestamp as a naive datetime."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def compute_pem_fingerprint(public_key_pem: str) -> str:
    """Compute SHA-256 fingerprint formatted as uppercase AA:BB:CC:... hex pairs."""
    digest = hashlib.sha256(public_key_pem.strip().encode("utf-8")).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


class User(db.Model):
    """Registered user account with PBKDF2 password hash and lockout state."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), nullable=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    failed_login_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow_naive)

    sessions = db.relationship(
        "SessionToken", back_populates="user", cascade="all, delete-orphan", lazy=True
    )
    keys = db.relationship(
        "KeyRecord", back_populates="owner", cascade="all, delete-orphan", lazy=True
    )
    files = db.relationship(
        "FileRecord", back_populates="owner", cascade="all, delete-orphan", lazy=True
    )

    def is_locked(self, now: datetime | None = None) -> bool:
        """Return True if account lock expiration timestamp is in the future."""
        if self.locked_until is None:
            return False
        current = now or utcnow_naive()
        return self.locked_until > current

    def unlock(self) -> None:
        """Reset lockout state and failed login counter."""
        self.failed_login_attempts = 0
        self.locked_until = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize safe user fields (never exposing password_hash)."""
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email or "",
            "role": self.role,
            "is_active": self.is_active,
            "failed_login_attempts": self.failed_login_attempts,
            "is_locked": self.is_locked(),
            "locked_until": (
                self.locked_until.isoformat() if self.locked_until else None
            ),
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class SessionToken(db.Model):
    """Server-persisted Base64 session token mapped to a user."""

    __tablename__ = "session_tokens"

    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.String(255), unique=True, nullable=False, index=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=False, index=True
    )
    expires_at = db.Column(db.DateTime, nullable=False)
    is_revoked = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow_naive)

    user = db.relationship("User", back_populates="sessions", lazy=True)

    def is_valid(self, now: datetime | None = None) -> bool:
        """Return True when token is unrevoked, unexpired, and user is active."""
        current = now or utcnow_naive()
        return (
            not self.is_revoked
            and self.expires_at > current
            and self.user is not None
            and self.user.is_active
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize session token metadata."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "is_revoked": self.is_revoked,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class KeyRecord(db.Model):
    """Public asymmetric key record owned by a user (never stores private keys)."""

    __tablename__ = "key_records"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=False, index=True
    )
    algorithm = db.Column(db.String(32), nullable=False)
    key_size_or_curve = db.Column(db.String(64), nullable=False)
    public_key_pem = db.Column(db.Text, nullable=False)
    fingerprint = db.Column(db.String(128), nullable=False, index=True)
    status = db.Column(db.String(32), nullable=False, default="active")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow_naive)

    owner = db.relationship("User", back_populates="keys", lazy=True)

    def to_dict(self) -> dict[str, Any]:
        """Serialize key record metadata."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "owner_username": self.owner.username if self.owner else None,
            "algorithm": self.algorithm,
            "key_size_or_curve": self.key_size_or_curve,
            "public_key_pem": self.public_key_pem,
            "fingerprint": self.fingerprint,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class FileRecord(db.Model):
    """Zero-knowledge encrypted file metadata (never stores plaintext file_key)."""

    __tablename__ = "file_records"

    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=False, index=True
    )
    original_filename = db.Column(db.String(255), nullable=False)
    stored_path = db.Column(db.String(512), nullable=False)
    file_size = db.Column(db.Integer, nullable=False, default=0)
    metadata_b64 = db.Column(db.Text, nullable=False, default="")
    sha256_hash = db.Column(db.String(64), nullable=False)
    signature_b64 = db.Column(db.Text, nullable=False, default="")
    nonce_info = db.Column(db.Text, nullable=False, default="")
    owner_wrapped_key_b64 = db.Column(db.Text, nullable=False, default="")
    verify_status = db.Column(db.String(32), nullable=False, default="PENDING")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow_naive)

    owner = db.relationship("User", back_populates="files", lazy=True)
    shares = db.relationship(
        "FileShare", back_populates="file", cascade="all, delete-orphan", lazy=True
    )

    def to_dict(self, include_shares: bool = False) -> dict[str, Any]:
        """Serialize zero-knowledge file metadata."""
        payload: dict[str, Any] = {
            "id": self.id,
            "owner_id": self.owner_id,
            "owner_username": self.owner.username if self.owner else None,
            "original_filename": self.original_filename,
            "stored_path": self.stored_path,
            "file_size": self.file_size,
            "metadata_b64": self.metadata_b64,
            "sha256_hash": self.sha256_hash,
            "signature_b64": self.signature_b64,
            "nonce_info": self.nonce_info,
            "owner_wrapped_key_b64": self.owner_wrapped_key_b64,
            "verify_status": self.verify_status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
        if include_shares:
            payload["shares"] = [share.to_dict() for share in self.shares]
        return payload


class FileShare(db.Model):
    """Per-recipient wrapped key grant and revocation state for a stored file."""

    __tablename__ = "file_shares"

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(
        db.Integer, db.ForeignKey("file_records.id"), nullable=False, index=True
    )
    recipient_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=False, index=True
    )
    recipient_wrapped_key_b64 = db.Column(db.Text, nullable=False)
    is_revoked = db.Column(db.Boolean, nullable=False, default=False)
    shared_at = db.Column(db.DateTime, nullable=False, default=utcnow_naive)
    revoked_at = db.Column(db.DateTime, nullable=True)

    file = db.relationship("FileRecord", back_populates="shares", lazy=True)
    recipient = db.relationship("User", lazy=True)

    def to_dict(self) -> dict[str, Any]:
        """Serialize file share grant."""
        return {
            "id": self.id,
            "file_id": self.file_id,
            "recipient_id": self.recipient_id,
            "recipient_username": (
                self.recipient.username if self.recipient else None
            ),
            "recipient_wrapped_key_b64": self.recipient_wrapped_key_b64,
            "is_revoked": self.is_revoked,
            "shared_at": self.shared_at.isoformat() if self.shared_at else None,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
        }


class AuditLog(db.Model):
    """Security audit trail entry for auth, file, key, and monitoring events."""

    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("users.id"), nullable=True, index=True
    )
    username = db.Column(db.String(80), nullable=False, default="anonymous")
    action = db.Column(db.String(64), nullable=False, index=True)
    level = db.Column(db.String(16), nullable=False, default="INFO", index=True)
    ip_address = db.Column(db.String(64), nullable=False, default="")
    details = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(
        db.DateTime, nullable=False, default=utcnow_naive, index=True
    )

    def to_dict(self) -> dict[str, Any]:
        """Serialize audit log event."""
        return {
            "id": self.id,
            "user_id": self.user_id,
            "username": self.username,
            "action": self.action,
            "level": self.level,
            "ip_address": self.ip_address,
            "details": self.details,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


def _make_sample_rsa_keypair() -> tuple[rsa.RSAPrivateKey, str]:
    """Generate an RSA-2048 keypair and return (private_key, public_pem)."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return priv, pub_pem


def _make_sample_ecc_pub_pem() -> str:
    """Generate an ECC SECP256R1 public key PEM for initial seeding."""
    priv = ec.generate_private_key(ec.SECP256R1())
    return (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )


def init_db(app: Any) -> None:
    """Create database tables and seed initial users, keys, files, shares, and logs."""
    with app.app_context():
        db.create_all()
        if User.query.first() is not None:
            return

        admin = User(
            username="admin",
            email="admin@securevault.local",
            password_hash=generate_password_hash(
                "Admin@123", method="pbkdf2:sha256", salt_length=16
            ),
            role="admin",
            is_active=True,
        )
        user1 = User(
            username="user1",
            email="user1@securevault.local",
            password_hash=generate_password_hash(
                "User@123", method="pbkdf2:sha256", salt_length=16
            ),
            role="user",
            is_active=True,
        )
        user2 = User(
            username="user2",
            email="user2@securevault.local",
            password_hash=generate_password_hash(
                "User@123", method="pbkdf2:sha256", salt_length=16
            ),
            role="user",
            is_active=True,
        )
        db.session.add_all([admin, user1, user2])
        db.session.flush()

        admin_priv, admin_pub_pem = _make_sample_rsa_keypair()
        user1_priv, user1_pub_pem = _make_sample_rsa_keypair()
        user2_pub_pem = _make_sample_ecc_pub_pem()

        key_admin = KeyRecord(
            user_id=admin.id,
            algorithm="RSA",
            key_size_or_curve="2048",
            public_key_pem=admin_pub_pem,
            fingerprint=compute_pem_fingerprint(admin_pub_pem),
            status="active",
        )
        key_user1 = KeyRecord(
            user_id=user1.id,
            algorithm="RSA",
            key_size_or_curve="2048",
            public_key_pem=user1_pub_pem,
            fingerprint=compute_pem_fingerprint(user1_pub_pem),
            status="active",
        )
        key_user2 = KeyRecord(
            user_id=user2.id,
            algorithm="ECC",
            key_size_or_curve="SECP256R1",
            public_key_pem=user2_pub_pem,
            fingerprint=compute_pem_fingerprint(user2_pub_pem),
            status="active",
        )
        db.session.add_all([key_admin, key_user1, key_user2])

        upload_root = Path(app.config.get("UPLOAD_FOLDER") or "uploads")
        upload_root.mkdir(parents=True, exist_ok=True)

        # Sample Zero-Knowledge ciphertext blobs (opaque encrypted bytes only)
        sample1_cipher = os.urandom(256)
        sample1_path = upload_root / "seed_confidential_report.enc"
        sample1_path.write_bytes(sample1_cipher)
        sample1_hash = hashlib.sha256(sample1_cipher).hexdigest()
        sample1_sig = user1_priv.sign(
            sample1_hash.encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        sample1_meta = base64.b64encode(
            json.dumps(
                {
                    "original_filename": "confidential_report.pdf",
                    "algorithm": "AES-256-GCM",
                    "chunk_size": 65536,
                    "zero_knowledge": True,
                }
            ).encode("utf-8")
        ).decode("ascii")
        sample1_wrapped = base64.b64encode(
            user1_priv.public_key().encrypt(
                os.urandom(32),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        ).decode("ascii")

        sample2_cipher = os.urandom(192)
        sample2_path = upload_root / "seed_audit_policy.enc"
        sample2_path.write_bytes(sample2_cipher)
        sample2_hash = hashlib.sha256(sample2_cipher).hexdigest()
        sample2_sig = admin_priv.sign(
            sample2_hash.encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        sample2_meta = base64.b64encode(
            json.dumps(
                {
                    "original_filename": "security_policy_v1.txt",
                    "algorithm": "AES-256-GCM",
                    "chunk_size": 65536,
                    "zero_knowledge": True,
                }
            ).encode("utf-8")
        ).decode("ascii")
        sample2_wrapped = base64.b64encode(os.urandom(256)).decode("ascii")

        file1 = FileRecord(
            owner_id=user1.id,
            original_filename="confidential_report.pdf",
            stored_path=str(sample1_path),
            file_size=len(sample1_cipher),
            metadata_b64=sample1_meta,
            sha256_hash=sample1_hash,
            signature_b64=base64.b64encode(sample1_sig).decode("ascii"),
            nonce_info=json.dumps(
                {
                    "base_nonce_b64": base64.b64encode(os.urandom(8)).decode("ascii"),
                    "chunks": 1,
                }
            ),
            owner_wrapped_key_b64=sample1_wrapped,
            verify_status="VALID",
        )
        file2 = FileRecord(
            owner_id=admin.id,
            original_filename="security_policy_v1.txt",
            stored_path=str(sample2_path),
            file_size=len(sample2_cipher),
            metadata_b64=sample2_meta,
            sha256_hash=sample2_hash,
            signature_b64=base64.b64encode(sample2_sig).decode("ascii"),
            nonce_info=json.dumps(
                {
                    "base_nonce_b64": base64.b64encode(os.urandom(8)).decode("ascii"),
                    "chunks": 1,
                }
            ),
            owner_wrapped_key_b64=sample2_wrapped,
            verify_status="VALID",
        )
        db.session.add_all([file1, file2])
        db.session.flush()

        share1 = FileShare(
            file_id=file1.id,
            recipient_id=user2.id,
            recipient_wrapped_key_b64=base64.b64encode(os.urandom(128)).decode("ascii"),
            is_revoked=False,
        )
        db.session.add(share1)

        logs = [
            AuditLog(
                user_id=admin.id,
                username=admin.username,
                action="SYSTEM_INIT",
                level="INFO",
                ip_address="127.0.0.1",
                details="Database initialized with default users and zero-knowledge sample records.",
            ),
            AuditLog(
                user_id=user1.id,
                username=user1.username,
                action="KEY_GENERATE",
                level="INFO",
                ip_address="127.0.0.1",
                details=f"Generated RSA-2048 public key ({key_user1.fingerprint[:23]}...).",
            ),
            AuditLog(
                user_id=user1.id,
                username=user1.username,
                action="FILE_UPLOAD",
                level="INFO",
                ip_address="127.0.0.1",
                details="Uploaded encrypted confidential_report.pdf (Zero-Knowledge ciphertext).",
            ),
            AuditLog(
                user_id=user1.id,
                username=user1.username,
                action="FILE_SHARE",
                level="INFO",
                ip_address="127.0.0.1",
                details="Shared confidential_report.pdf wrapped key with user2.",
            ),
        ]
        db.session.add_all(logs)
        db.session.commit()
