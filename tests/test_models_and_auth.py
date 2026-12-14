"""Unit and integration tests for OOP SQLAlchemy models and AuthService."""

from __future__ import annotations

import base64
from datetime import timedelta

from backend.models.models import (
    AuditLog,
    FileRecord,
    FileShare,
    KeyRecord,
    SessionToken,
    User,
    compute_pem_fingerprint,
    db,
    utcnow_naive,
)
from backend.services.auth_service import AuthService


def test_seeded_models_and_oop_methods(app) -> None:
    """Verify seeded ORM models, relationships, fingerprinting, and safe serialization."""
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        user1 = User.query.filter_by(username="user1").first()
        user2 = User.query.filter_by(username="user2").first()

        assert admin is not None and admin.role == "admin"
        assert user1 is not None and user1.role == "user"
        assert user2 is not None and user2.role == "user"

        admin_dict = admin.to_dict()
        assert "password_hash" not in admin_dict
        assert admin_dict["username"] == "admin"
        assert admin_dict["is_locked"] is False

        assert KeyRecord.query.filter_by(user_id=user1.id).count() >= 1
        key_rec = KeyRecord.query.filter_by(user_id=user1.id).first()
        assert key_rec is not None
        assert key_rec.fingerprint == compute_pem_fingerprint(key_rec.public_key_pem)
        assert ":" in key_rec.fingerprint

        file_rec = FileRecord.query.filter_by(owner_id=user1.id).first()
        assert file_rec is not None
        file_dict = file_rec.to_dict(include_shares=True)
        assert "file_key" not in file_dict
        assert file_dict["owner_wrapped_key_b64"]
        assert len(file_dict["shares"]) >= 1

        share = FileShare.query.filter_by(file_id=file_rec.id).first()
        assert share is not None
        assert share.is_revoked is False
        assert AuditLog.query.count() >= 1

        assert admin.is_locked() is False
        admin.locked_until = utcnow_naive() + timedelta(minutes=5)
        assert admin.is_locked() is True
        admin.unlock()
        assert admin.is_locked() is False
        assert admin.failed_login_attempts == 0


def test_pbkdf2_salted_hashing_and_verification(app) -> None:
    """Verify AuthService uses salted PBKDF2-SHA256 hashes with unique salts."""
    with app.app_context():
        auth = AuthService()
        hash1, salt1 = auth.hash_password("StrongPass!23")
        hash2, salt2 = auth.hash_password("StrongPass!23")

        assert hash1.startswith("pbkdf2:sha256:")
        assert salt1 and salt2
        assert salt1 != salt2
        assert hash1 != hash2
        assert auth.verify_password("StrongPass!23", hash1, salt1) is True
        assert auth.verify_password("WrongPass!23", hash1, salt1) is False

        fixed_salt = b"0123456789abcdef"
        hex_hash, hex_salt = auth.hash_password("FixedSaltPass", salt=fixed_salt)
        assert hex_salt == fixed_salt.hex()
        assert auth.verify_password("FixedSaltPass", hex_hash, hex_salt) is True
        assert auth.verify_password("OtherPass", hex_hash, hex_salt) is False


def test_register_login_base64_token_and_logout_revoke(client, app) -> None:
    """Test /register, /login Base64 session token, /me, and /logout revocation."""
    reg_resp = client.post(
        "/api/auth/register",
        json={
            "username": "alice",
            "password": "AlicePassword@2026",
            "email": "alice@example.com",
        },
    )
    assert reg_resp.status_code == 201
    reg_json = reg_resp.get_json()
    assert reg_json["success"] is True
    assert reg_json["data"]["user"]["username"] == "alice"
    assert reg_json["data"]["user"]["role"] == "user"

    dup_resp = client.post(
        "/api/auth/register",
        json={"username": "alice", "password": "AlicePassword@2026"},
    )
    assert dup_resp.status_code == 409
    assert dup_resp.get_json()["error_code"] == "USER_EXISTS"

    login_resp = client.post(
        "/api/auth/login",
        json={"username": "alice", "password": "AlicePassword@2026"},
    )
    assert login_resp.status_code == 200
    login_data = login_resp.get_json()["data"]
    token = login_data["token"]

    decoded_raw = base64.b64decode(token.encode("ascii"), validate=True)
    assert len(decoded_raw) >= 16

    with app.app_context():
        token_row = SessionToken.query.filter_by(token=token).first()
        assert token_row is not None
        assert token_row.is_valid() is True

    headers = {"Authorization": f"Bearer {token}"}
    me_resp = client.get("/api/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.get_json()["data"]["user"]["username"] == "alice"

    logout_resp = client.post("/api/auth/logout", headers=headers)
    assert logout_resp.status_code == 200
    assert logout_resp.get_json()["data"]["revoked"] is True

    with app.app_context():
        token_row = SessionToken.query.filter_by(token=token).first()
        assert token_row is not None
        assert token_row.is_revoked is True
        assert token_row.is_valid() is False
        logout_audit = AuditLog.query.filter_by(
            username="alice", action="LOGOUT"
        ).first()
        assert logout_audit is not None

    me_after = client.get("/api/auth/me", headers=headers)
    assert me_after.status_code == 401
    assert me_after.get_json()["error_code"] == "UNAUTHORIZED"


def test_temporary_account_lockout_and_admin_unlock(client, app, auth_headers) -> None:
    """Verify 5 failed logins trigger HTTP 423 ACCOUNT_LOCKED + AuditLog + admin unlock."""
    for attempt in range(4):
        resp = client.post(
            "/api/auth/login",
            json={"username": "user2", "password": f"WrongPass{attempt}"},
        )
        assert resp.status_code == 401
        assert resp.get_json()["error_code"] == "INVALID_CREDENTIALS"

    locked_resp = client.post(
        "/api/auth/login",
        json={"username": "user2", "password": "WrongPassFinal"},
    )
    assert locked_resp.status_code == 423
    locked_json = locked_resp.get_json()
    assert locked_json["success"] is False
    assert locked_json["error_code"] == "ACCOUNT_LOCKED"

    # Even the correct password must be rejected with 423 while locked.
    blocked_valid = client.post(
        "/api/auth/login",
        json={"username": "user2", "password": "User@123"},
    )
    assert blocked_valid.status_code == 423
    assert blocked_valid.get_json()["error_code"] == "ACCOUNT_LOCKED"

    with app.app_context():
        user2 = User.query.filter_by(username="user2").first()
        assert user2 is not None
        assert user2.is_locked() is True
        user2_id = user2.id

        failed_count = AuditLog.query.filter_by(
            username="user2", action="LOGIN_FAILED"
        ).count()
        locked_log = AuditLog.query.filter_by(
            username="user2", action="ACCOUNT_LOCKED"
        ).first()
        assert failed_count >= 5
        assert locked_log is not None

    admin_hdrs = auth_headers("admin", "Admin@123")
    unlock_resp = client.patch(
        f"/api/admin/users/{user2_id}",
        headers=admin_hdrs,
        json={"unlock": True},
    )
    assert unlock_resp.status_code == 200
    assert unlock_resp.get_json()["data"]["user"]["is_locked"] is False

    recovered_resp = client.post(
        "/api/auth/login",
        json={"username": "user2", "password": "User@123"},
    )
    assert recovered_resp.status_code == 200
    assert recovered_resp.get_json()["data"]["token"]


def test_lockout_disabled_allows_login_after_failures(app_factory) -> None:
    """Verify ENABLE_ACCOUNT_LOCKOUT=false disables temporary account lockouts."""
    unlocked_app = app_factory(
        {"ENABLE_ACCOUNT_LOCKOUT": False, "MAX_FAILED_LOGINS": 2}
    )
    test_client = unlocked_app.test_client()

    for _ in range(3):
        resp = test_client.post(
            "/api/auth/login",
            json={"username": "user1", "password": "BadPassword"},
        )
        assert resp.status_code == 401

    ok_resp = test_client.post(
        "/api/auth/login",
        json={"username": "user1", "password": "User@123"},
    )
    assert ok_resp.status_code == 200
