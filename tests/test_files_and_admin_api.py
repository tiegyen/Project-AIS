"""Integration tests for Zero-Knowledge files, share/revoke, verify, and admin APIs."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path

from backend.models.models import AuditLog, FileRecord, FileShare, db
from backend.services.ecc_hybrid_service import ECCHybridService
from backend.services.file_crypto_share_service import FileCryptoShareService
from backend.services.monitoring_service import MonitoringService
from backend.services.rsa_service import RSAService


def test_file_upload_download_zero_knowledge_and_audit_logs(
    client, app, auth_headers
) -> None:
    """Test Cau 1 multipart/JSON upload, binary/JSON download, ZK guard, and AuditLog."""
    user1_hdrs = auth_headers("user1", "User@123")

    # Zero-Knowledge guard must reject plaintext file_key on upload
    zk_reject = client.post(
        "/api/files/upload",
        headers=user1_hdrs,
        json={
            "original_filename": "secret.txt",
            "ciphertext_b64": base64.b64encode(b"opaque-bytes").decode("ascii"),
            "file_key": "plaintext-aes-key-never-allowed",
        },
    )
    assert zk_reject.status_code == 400
    assert zk_reject.get_json()["error_code"] == "ZERO_KNOWLEDGE_VIOLATION"

    # Simulated client-side encrypted ciphertext bytes (plaintext never leaves client)
    plaintext_secret = b"CLIENT_PLAINTEXT_NEVER_SENT_TO_SERVER"
    ciphertext = b"OPAQUE_CIPHERTEXT_" + hashlib.sha256(plaintext_secret).digest()
    cipher_sha256 = hashlib.sha256(ciphertext).hexdigest()
    meta_b64 = base64.b64encode(
        json.dumps({"original_filename": "report.pdf", "algo": "AES-256-GCM"}).encode(
            "utf-8"
        )
    ).decode("ascii")
    owner_wrapped_b64 = base64.b64encode(b"wrapped-key-for-user1").decode("ascii")

    up_resp = client.post(
        "/api/files/upload",
        headers=user1_hdrs,
        data={
            "file": (io.BytesIO(ciphertext), "report.pdf.enc"),
            "original_filename": "report.pdf",
            "metadata_b64": meta_b64,
            "sha256_hash": cipher_sha256,
            "nonce_info": json.dumps({"base_nonce_b64": base64.b64encode(os.urandom(8)).decode("ascii")}),
            "owner_wrapped_key_b64": owner_wrapped_b64,
        },
        content_type="multipart/form-data",
    )
    assert up_resp.status_code == 201
    up_data = up_resp.get_json()["data"]
    file_id = up_data["id"]
    assert up_data["sha256_hash"] == cipher_sha256
    assert "file_key" not in up_data

    # Verify Zero-Knowledge storage on disk: only ciphertext is stored
    with app.app_context():
        rec = db.session.get(FileRecord, file_id)
        assert rec is not None
        disk_bytes = Path(rec.stored_path).read_bytes()
        assert disk_bytes == ciphertext
        assert plaintext_secret not in disk_bytes
        upload_log = (
            AuditLog.query.filter_by(username="user1", action="FILE_UPLOAD")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert upload_log is not None

    # Default binary download
    bin_resp = client.get(f"/api/files/{file_id}/download", headers=user1_hdrs)
    assert bin_resp.status_code == 200
    assert bin_resp.data == ciphertext
    assert bin_resp.headers.get("X-File-SHA256") == cipher_sha256

    # Optional ?format=json download
    json_resp = client.get(
        f"/api/files/{file_id}/download?format=json", headers=user1_hdrs
    )
    assert json_resp.status_code == 200
    dl_data = json_resp.get_json()["data"]
    assert base64.b64decode(dl_data["ciphertext_b64"]) == ciphertext
    assert dl_data["wrapped_key_b64"] == owner_wrapped_b64

    with app.app_context():
        dl_log = (
            AuditLog.query.filter_by(username="user1", action="FILE_DOWNLOAD")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert dl_log is not None


def test_cau3_share_rewrap_revoke_verify_and_public_key_lookup(
    client, app, auth_headers
) -> None:
    """Test Cau 3 mock crypto helpers, real DB share/revoke, verify, and public-key lookup."""
    share_svc = FileCryptoShareService()
    rsa_svc = RSAService()
    ecc_svc = ECCHybridService()

    # Mock DH & chunk helper signatures remain compatible
    a_priv, a_pub = share_svc.dh_generate_keypair()
    sk_a = share_svc.derive_session_key(share_svc.dh_compute_shared_secret(a_priv, a_pub))
    assert len(sk_a) == 32

    file_key = os.urandom(32)
    base_nonce = os.urandom(8)
    enc_chunk = share_svc.encrypt_chunk_gcm(
        file_key, base_nonce, 0, b"Chunk #0 Secret", aad=b"chunk-0"
    )
    assert (
        share_svc.decrypt_chunk_gcm(
            file_key, base_nonce, 0, enc_chunk, aad=b"chunk-0"
        )
        == b"Chunk #0 Secret"
    )

    user1_hdrs = auth_headers("user1", "User@123")
    user2_hdrs = auth_headers("user2", "User@123")

    user1_rsa = rsa_svc.generate_keypair(bits=2048)
    pub_lookup = client.get("/api/users/user2/public-key", headers=user1_hdrs)
    assert pub_lookup.status_code == 200
    user2_pub_pem = pub_lookup.get_json()["data"]["public_key_pem"]

    missing_lookup = client.get("/api/users/no_such_user/public-key", headers=user1_hdrs)
    assert missing_lookup.status_code == 404

    owner_wrapped_bytes = ecc_svc.wrap_aes_key_rsa(file_key, user1_rsa["public_key_pem"])
    owner_wrapped_b64 = base64.b64encode(owner_wrapped_bytes).decode("ascii")
    rewrapped = share_svc.rewrap_file_key_for_share(
        owner_wrapped_b64,
        user1_rsa["private_key_pem"],
        user2_pub_pem,
        scheme="ECC",
    )
    assert rewrapped["scheme"] == "ECC"
    assert rewrapped["is_mock"] is True
    recipient_wrapped_b64 = rewrapped["recipient_wrapped_key_b64"]

    reg_key_resp = client.post(
        "/api/crypto/keys",
        headers=user1_hdrs,
        json={"algorithm": "RSA", "key_size": 2048},
    )
    assert reg_key_resp.status_code == 201
    signing_priv_pem = reg_key_resp.get_json()["data"]["private_key_pem"]

    ciphertext = enc_chunk
    cipher_hash = hashlib.sha256(ciphertext).hexdigest()
    sig_b64 = base64.b64encode(
        rsa_svc.sign_bytes(cipher_hash.encode("utf-8"), signing_priv_pem)
    ).decode("ascii")

    up_resp = client.post(
        "/api/files/upload",
        headers=user1_hdrs,
        json={
            "original_filename": "shared_doc.enc",
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            "sha256_hash": cipher_hash,
            "signature_b64": sig_b64,
            "owner_wrapped_key_b64": owner_wrapped_b64,
        },
    )
    assert up_resp.status_code == 201
    file_id = up_resp.get_json()["data"]["id"]

    denied_resp = client.get(f"/api/files/{file_id}/download", headers=user2_hdrs)
    assert denied_resp.status_code == 403
    assert denied_resp.get_json()["error_code"] == "ACCESS_DENIED"

    zk_share_reject = client.post(
        f"/api/files/{file_id}/share",
        headers=user1_hdrs,
        json={"recipient_username": "user2", "file_key": "raw-key"},
    )
    assert zk_share_reject.status_code == 400
    assert zk_share_reject.get_json()["error_code"] == "ZERO_KNOWLEDGE_VIOLATION"

    share_resp = client.post(
        f"/api/files/{file_id}/share",
        headers=user1_hdrs,
        json={
            "recipient_username": "user2",
            "recipient_wrapped_key_b64": recipient_wrapped_b64,
        },
    )
    assert share_resp.status_code == 201
    assert share_resp.get_json()["data"]["share"]["is_revoked"] is False

    u2_files = client.get("/api/files", headers=user2_hdrs).get_json()["data"]["files"]
    shared_items = [item for item in u2_files if item["id"] == file_id]
    assert len(shared_items) == 1
    assert shared_items[0]["access_role"] == "recipient"

    u2_dl = client.get(f"/api/files/{file_id}/download?format=json", headers=user2_hdrs)
    assert u2_dl.status_code == 200
    assert u2_dl.get_json()["data"]["wrapped_key_b64"] == recipient_wrapped_b64

    verify_ok = client.get(f"/api/files/{file_id}/verify", headers=user2_hdrs)
    assert verify_ok.status_code == 200
    v_data = verify_ok.get_json()["data"]
    assert v_data["valid"] is True
    assert v_data["hash_match"] is True
    assert v_data["signature_valid"] is True
    assert v_data["verify_status"] == "VALID"

    revoke_resp = client.post(
        f"/api/files/{file_id}/revoke",
        headers=user1_hdrs,
        json={"recipient_username": "user2"},
    )
    assert revoke_resp.status_code == 200
    assert revoke_resp.get_json()["data"]["share"]["is_revoked"] is True

    revoked_dl = client.get(f"/api/files/{file_id}/download", headers=user2_hdrs)
    assert revoked_dl.status_code == 403
    assert revoked_dl.get_json()["error_code"] == "ACCESS_DENIED"

    with app.app_context():
        rec = db.session.get(FileRecord, file_id)
        assert rec is not None
        Path(rec.stored_path).write_bytes(b"corrupted-ciphertext-bytes")

    verify_tampered = client.get(f"/api/files/{file_id}/verify", headers=user1_hdrs)
    assert verify_tampered.status_code == 200
    t_data = verify_tampered.get_json()["data"]
    assert t_data["valid"] is False
    assert t_data["hash_match"] is False
    assert t_data["verify_status"] == "TAMPERED"

    del_forbidden = client.delete(f"/api/files/{file_id}", headers=user2_hdrs)
    assert del_forbidden.status_code == 403
    del_ok = client.delete(f"/api/files/{file_id}", headers=user1_hdrs)
    assert del_ok.status_code == 200

    with app.app_context():
        any_share = FileShare.query.filter_by(is_revoked=False).first()
        if any_share is not None:
            assert (
                share_svc.revoke_file_share(any_share.file_id, any_share.recipient_id)
                is True
            )


def test_admin_monitoring_users_audit_csv_and_authz_checks(
    client, app, auth_headers
) -> None:
    """Verify 401/403 access controls, mock monitoring/alerts, real user CRUD, and CSV export."""
    for method, url in (
        ("GET", "/api/files"),
        ("GET", "/api/crypto/keys"),
        ("GET", "/api/admin/monitoring"),
        ("GET", "/api/admin/users"),
        ("GET", "/api/admin/audit-logs"),
        ("GET", "/api/admin/alerts"),
    ):
        resp = client.open(url, method=method)
        assert resp.status_code == 401
        assert resp.get_json()["error_code"] == "UNAUTHORIZED"

    user1_hdrs = auth_headers("user1", "User@123")
    for url in (
        "/api/admin/monitoring",
        "/api/admin/users",
        "/api/admin/audit-logs",
        "/api/admin/alerts",
    ):
        resp = client.get(url, headers=user1_hdrs)
        assert resp.status_code == 403
        assert resp.get_json()["error_code"] == "FORBIDDEN"

    admin_hdrs = auth_headers("admin", "Admin@123")
    mon_resp = client.get("/api/admin/monitoring", headers=admin_hdrs)
    assert mon_resp.status_code == 200
    mon_data = mon_resp.get_json()["data"]
    assert mon_data["metrics"]["is_mock"] is True
    assert "cpu_percent" in mon_data["metrics"]
    assert "ram_percent" in mon_data["metrics"]
    assert "connections_count" in mon_data["metrics"]
    assert mon_data["stats"]["total_users"] >= 3

    with app.app_context():
        mon_svc = MonitoringService()
        assert (
            mon_svc.send_telegram_alert(
                "First QA alert", category="qa_unique_cat", cooldown_seconds=60
            )
            is True
        )
        assert (
            mon_svc.send_telegram_alert(
                "Second QA alert", category="qa_unique_cat", cooldown_seconds=60
            )
            is False
        )

    alerts_resp = client.get("/api/admin/alerts", headers=admin_hdrs)
    assert alerts_resp.status_code == 200
    alerts_data = alerts_resp.get_json()["data"]
    assert alerts_data["is_mock"] is True
    assert alerts_data["rate_limit"]["cooldown_seconds"] == 60
    assert any(a["status"] == "rate_limited" for a in alerts_data["alerts"])

    users_resp = client.get("/api/admin/users?search=user1", headers=admin_hdrs)
    assert users_resp.status_code == 200
    assert len(users_resp.get_json()["data"]["users"]) == 1

    create_resp = client.post(
        "/api/admin/users",
        headers=admin_hdrs,
        json={"username": "auditor", "password": "AuditPass@123", "role": "user"},
    )
    assert create_resp.status_code == 201
    new_user_id = create_resp.get_json()["data"]["user"]["id"]

    patch_resp = client.patch(
        f"/api/admin/users/{new_user_id}",
        headers=admin_hdrs,
        json={"role": "admin", "is_active": False},
    )
    assert patch_resp.status_code == 200
    patched_user = patch_resp.get_json()["data"]["user"]
    assert patched_user["role"] == "admin"
    assert patched_user["is_active"] is False

    logs_resp = client.get(
        "/api/admin/audit-logs?action=LOGIN_SUCCESS&level=INFO&username=admin",
        headers=admin_hdrs,
    )
    assert logs_resp.status_code == 200
    logs = logs_resp.get_json()["data"]["logs"]
    assert len(logs) >= 1
    assert all(row["action"] == "LOGIN_SUCCESS" for row in logs)

    csv_resp = client.get(
        "/api/admin/audit-logs?format=csv&limit=20", headers=admin_hdrs
    )
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.mimetype
    rows = list(csv.DictReader(io.StringIO(csv_resp.data.decode("utf-8"))))
    assert len(rows) >= 1
    assert {"id", "created_at", "username", "action", "level"} <= set(rows[0].keys())
