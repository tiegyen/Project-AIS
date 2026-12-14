"""Zero-knowledge file upload, download, sharing, revocation, and verification routes (/api/files/*)."""

from __future__ import annotations

import base64
import uuid
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, current_app, g, request
from werkzeug.utils import secure_filename

from backend.models.models import FileRecord, FileShare, KeyRecord, User, db, utcnow_naive
from backend.routes.helpers import (
    api_err,
    api_ok,
    get_client_ip,
    get_json_body,
    login_required,
)
from backend.services.ecc_hybrid_service import ECCHybridService
from backend.services.file_sign_service import FileSignService
from backend.services.monitoring_service import MonitoringService
from backend.services.rsa_service import RSAService

file_bp = Blueprint("file_api", __name__)


def _has_file_access(record: FileRecord, user: User) -> tuple[bool, FileShare | None]:
    """Return (allowed, active_share_or_None) for owner or active share recipient."""
    if record.owner_id == user.id:
        return True, None
    share = FileShare.query.filter_by(
        file_id=record.id, recipient_id=user.id, is_revoked=False
    ).first()
    if share is not None:
        return True, share
    return False, None


@file_bp.post("/api/files/upload")
@login_required
def upload_file() -> tuple:
    """Store zero-knowledge ciphertext file + wrapped key + metadata_b64 + signature."""
    upload_dir = Path(current_app.config["UPLOAD_FOLDER"])
    upload_dir.mkdir(parents=True, exist_ok=True)

    if request.files and "file" in request.files:
        file_obj = request.files["file"]
        form = request.form
        if form.get("file_key") or form.get("plaintext_key"):
            return api_err(
                "Zero-Knowledge violation: plaintext file_key must never be sent.",
                400,
                "ZERO_KNOWLEDGE_VIOLATION",
            )
        original_filename = secure_filename(
            form.get("original_filename") or file_obj.filename or "upload.enc"
        )
        raw_bytes = file_obj.read()
        metadata_b64 = str(form.get("metadata_b64") or "")
        sha256_hash = str(form.get("sha256_hash") or "")
        signature_b64 = str(form.get("signature_b64") or "")
        nonce_info = str(form.get("nonce_info") or "")
        owner_wrapped_key_b64 = str(form.get("owner_wrapped_key_b64") or "")
        verify_status = str(form.get("verify_status") or "")
    else:
        body = get_json_body()
        if body.get("file_key") or body.get("plaintext_key"):
            return api_err(
                "Zero-Knowledge violation: plaintext file_key must never be sent.",
                400,
                "ZERO_KNOWLEDGE_VIOLATION",
            )
        content_b64 = body.get("ciphertext_b64") or body.get("content_b64")
        if not content_b64:
            return api_err(
                "Multipart 'file' or JSON 'ciphertext_b64' is required.",
                400,
                "INVALID_INPUT",
            )
        try:
            raw_bytes = base64.b64decode(str(content_b64))
        except Exception:
            return api_err("Invalid Base64 ciphertext payload.", 400, "INVALID_INPUT")
        original_filename = secure_filename(
            str(body.get("original_filename") or "upload.enc")
        )
        metadata_b64 = str(body.get("metadata_b64") or "")
        sha256_hash = str(body.get("sha256_hash") or "")
        signature_b64 = str(body.get("signature_b64") or "")
        nonce_info = str(body.get("nonce_info") or "")
        owner_wrapped_key_b64 = str(body.get("owner_wrapped_key_b64") or "")
        verify_status = str(body.get("verify_status") or "")

    safe_name = original_filename or "vault_item.enc"
    stored_path = upload_dir / f"{uuid.uuid4().hex}_{safe_name}.enc"
    stored_path.write_bytes(raw_bytes)

    computed_hash = FileSignService().compute_file_sha256(str(stored_path))
    final_hash = sha256_hash or computed_hash
    if not verify_status:
        if sha256_hash and sha256_hash.lower() != computed_hash.lower():
            verify_status = "INVALID"
        elif signature_b64:
            verify_status = "VALID"
        else:
            verify_status = "PENDING"

    record = FileRecord(
        owner_id=g.current_user.id,
        original_filename=safe_name,
        stored_path=str(stored_path),
        file_size=len(raw_bytes),
        metadata_b64=metadata_b64,
        sha256_hash=final_hash,
        signature_b64=signature_b64,
        nonce_info=nonce_info,
        owner_wrapped_key_b64=owner_wrapped_key_b64,
        verify_status=verify_status,
    )
    db.session.add(record)
    db.session.commit()

    MonitoringService().record_audit_log(
        user_id=g.current_user.id,
        username=g.current_user.username,
        action="FILE_UPLOAD",
        ip_address=get_client_ip(),
        detail=f"Uploaded '{record.original_filename}' ({record.file_size} B, sha256={record.sha256_hash[:12]}...).",
    )
    file_dict = record.to_dict()
    return api_ok({**file_dict, "file": file_dict}, "File uploaded.", 201)


@file_bp.get("/api/files")
@login_required
def list_files() -> tuple:
    """List files accessible to current user (or all files for admin)."""
    if g.current_user.role == "admin" and request.args.get("scope") != "mine":
        records = FileRecord.query.order_by(FileRecord.id.desc()).all()
        items = []
        for rec in records:
            item = rec.to_dict(include_shares=True)
            item["access_role"] = "owner" if rec.owner_id == g.current_user.id else "admin"
            items.append(item)
        return api_ok({"files": items}, "All vault files retrieved.", 200)

    owned = FileRecord.query.filter_by(owner_id=g.current_user.id).order_by(
        FileRecord.id.desc()
    ).all()
    shared_rows = FileShare.query.filter_by(
        recipient_id=g.current_user.id, is_revoked=False
    ).all()

    items: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    for rec in owned:
        item = rec.to_dict(include_shares=True)
        item["access_role"] = "owner"
        items.append(item)
        seen_ids.add(rec.id)

    for share in shared_rows:
        if share.file and share.file.id not in seen_ids:
            item = share.file.to_dict(include_shares=False)
            item["access_role"] = "recipient"
            item["recipient_wrapped_key_b64"] = share.recipient_wrapped_key_b64
            items.append(item)
            seen_ids.add(share.file.id)

    return api_ok({"files": items}, "Files retrieved.", 200)


@file_bp.get("/api/files/<int:file_id>/download")
@login_required
def download_file(file_id: int) -> Any:
    """Download encrypted ciphertext bytes (or JSON envelope with ?format=json)."""
    record = db.session.get(FileRecord, file_id)
    if record is None:
        return api_err("File not found.", 404, "FILE_NOT_FOUND")

    allowed, share = _has_file_access(record, g.current_user)
    if not allowed:
        return api_err(
            "Access denied or share permission revoked.", 403, "ACCESS_DENIED"
        )

    stored = Path(record.stored_path)
    if not stored.is_file():
        return api_err(
            "Ciphertext file missing on server storage.", 404, "FILE_MISSING_ON_DISK"
        )

    raw_bytes = stored.read_bytes()
    MonitoringService().record_audit_log(
        user_id=g.current_user.id,
        username=g.current_user.username,
        action="FILE_DOWNLOAD",
        ip_address=get_client_ip(),
        detail=f"Downloaded file #{record.id} ('{record.original_filename}').",
    )

    wrapped_key = (
        record.owner_wrapped_key_b64
        if record.owner_id == g.current_user.id
        else (share.recipient_wrapped_key_b64 if share else "")
    )
    if request.args.get("format", "").lower() == "json":
        return api_ok(
            {
                "file": record.to_dict(),
                "ciphertext_b64": base64.b64encode(raw_bytes).decode("ascii"),
                "wrapped_key_b64": wrapped_key,
            },
            "File payload retrieved.",
            200,
        )

    return Response(
        raw_bytes,
        status=200,
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{record.original_filename}.enc"',
            "X-File-SHA256": record.sha256_hash,
            "X-Verify-Status": record.verify_status,
        },
    )


@file_bp.delete("/api/files/<int:file_id>")
@login_required
def delete_file(file_id: int) -> tuple:
    """Delete a stored file record and its ciphertext blob (owner or admin)."""
    record = db.session.get(FileRecord, file_id)
    if record is None:
        return api_err("File not found.", 404, "FILE_NOT_FOUND")
    if record.owner_id != g.current_user.id and g.current_user.role != "admin":
        return api_err("Only file owner or admin may delete this file.", 403, "FORBIDDEN")

    stored = Path(record.stored_path)
    if stored.is_file():
        stored.unlink(missing_ok=True)
    filename = record.original_filename
    db.session.delete(record)
    db.session.commit()

    MonitoringService().record_audit_log(
        user_id=g.current_user.id,
        username=g.current_user.username,
        action="FILE_DELETE",
        level="WARNING",
        ip_address=get_client_ip(),
        detail=f"Deleted file #{file_id} ('{filename}').",
    )
    return api_ok({"deleted_id": file_id}, "File deleted.", 200)


@file_bp.post("/api/files/<int:file_id>/share")
@login_required
def share_file(file_id: int) -> tuple:
    """Share file by storing recipient-wrapped key (Zero-Knowledge server)."""
    record = db.session.get(FileRecord, file_id)
    if record is None:
        return api_err("File not found.", 404, "FILE_NOT_FOUND")
    if record.owner_id != g.current_user.id:
        return api_err("Only the file owner may share this file.", 403, "FORBIDDEN")

    body = get_json_body()
    if body.get("file_key") or body.get("plaintext_key"):
        return api_err(
            "Zero-Knowledge violation: never send plaintext file_key when sharing.",
            400,
            "ZERO_KNOWLEDGE_VIOLATION",
        )

    wrapped_key_b64 = str(body.get("recipient_wrapped_key_b64") or "").strip()
    if not wrapped_key_b64:
        return api_err(
            "recipient_wrapped_key_b64 is required.", 400, "INVALID_INPUT"
        )

    recipient: User | None = None
    if body.get("recipient_id"):
        recipient = db.session.get(User, int(body["recipient_id"]))
    elif body.get("recipient_username"):
        recipient = User.query.filter_by(
            username=str(body["recipient_username"]).strip()
        ).first()
    if recipient is None:
        return api_err("Recipient user not found.", 404, "USER_NOT_FOUND")

    share = FileShare.query.filter_by(
        file_id=record.id, recipient_id=recipient.id
    ).first()
    if share is None:
        share = FileShare(
            file_id=record.id,
            recipient_id=recipient.id,
            recipient_wrapped_key_b64=wrapped_key_b64,
            is_revoked=False,
        )
        db.session.add(share)
    else:
        share.recipient_wrapped_key_b64 = wrapped_key_b64
        share.is_revoked = False
        share.revoked_at = None
        share.shared_at = utcnow_naive()

    db.session.commit()
    MonitoringService().record_audit_log(
        user_id=g.current_user.id,
        username=g.current_user.username,
        action="FILE_SHARE",
        ip_address=get_client_ip(),
        detail=f"Shared file #{record.id} ('{record.original_filename}') with '{recipient.username}'.",
    )
    return api_ok({"share": share.to_dict()}, "File shared with recipient.", 201)


@file_bp.post("/api/files/<int:file_id>/revoke")
@login_required
def revoke_share(file_id: int) -> tuple:
    """Revoke a recipient's share grant on file_id."""
    record = db.session.get(FileRecord, file_id)
    if record is None:
        return api_err("File not found.", 404, "FILE_NOT_FOUND")
    if record.owner_id != g.current_user.id and g.current_user.role != "admin":
        return api_err(
            "Only owner or admin may revoke file shares.", 403, "FORBIDDEN"
        )

    body = get_json_body()
    share: FileShare | None = None
    if body.get("share_id"):
        share = FileShare.query.filter_by(
            id=int(body["share_id"]), file_id=record.id
        ).first()
    elif body.get("recipient_id"):
        share = FileShare.query.filter_by(
            file_id=record.id, recipient_id=int(body["recipient_id"])
        ).first()
    elif body.get("recipient_username"):
        target = User.query.filter_by(
            username=str(body["recipient_username"]).strip()
        ).first()
        if target is not None:
            share = FileShare.query.filter_by(
                file_id=record.id, recipient_id=target.id
            ).first()

    if share is None:
        return api_err("Share record not found.", 404, "SHARE_NOT_FOUND")

    share.is_revoked = True
    share.revoked_at = utcnow_naive()
    db.session.commit()

    MonitoringService().record_audit_log(
        user_id=g.current_user.id,
        username=g.current_user.username,
        action="FILE_REVOKE",
        level="WARNING",
        ip_address=get_client_ip(),
        detail=f"Revoked share #{share.id} on file #{record.id}.",
    )
    return api_ok({"share": share.to_dict()}, "Share access revoked.", 200)


@file_bp.get("/api/files/<int:file_id>/verify")
@login_required
def verify_file(file_id: int) -> tuple:
    """Verify stored ciphertext SHA-256 integrity and optional digital signature."""
    record = db.session.get(FileRecord, file_id)
    if record is None:
        return api_err("File not found.", 404, "FILE_NOT_FOUND")

    allowed, _ = _has_file_access(record, g.current_user)
    if not allowed and g.current_user.role != "admin":
        return api_err("Access denied.", 403, "ACCESS_DENIED")

    stored = Path(record.stored_path)
    if not stored.is_file():
        record.verify_status = "MISSING"
        db.session.commit()
        return api_err("Ciphertext file missing on disk.", 404, "FILE_MISSING_ON_DISK")

    actual_hash = FileSignService().compute_file_sha256(str(stored))
    hash_match = actual_hash.lower() == record.sha256_hash.lower()

    sig_valid: bool | None = None
    explicit_pub_pem = request.args.get("public_key_pem", "").strip()
    if record.signature_b64:
        try:
            sig_bytes = base64.b64decode(record.signature_b64)
        except Exception:
            sig_bytes = b""
        if explicit_pub_pem:
            sig_valid = RSAService().verify_bytes(
                actual_hash.encode("utf-8"), sig_bytes, explicit_pub_pem
            ) or ECCHybridService().ecdsa_verify(
                actual_hash.encode("utf-8"), sig_bytes, explicit_pub_pem
            )
        else:
            owner_keys = KeyRecord.query.filter_by(
                user_id=record.owner_id, status="active"
            ).all()
            for key_row in owner_keys:
                if key_row.algorithm == "RSA" and RSAService().verify_bytes(
                    actual_hash.encode("utf-8"), sig_bytes, key_row.public_key_pem
                ):
                    sig_valid = True
                    break
                if key_row.algorithm == "ECC" and ECCHybridService().ecdsa_verify(
                    actual_hash.encode("utf-8"), sig_bytes, key_row.public_key_pem
                ):
                    sig_valid = True
                    break

    if not hash_match:
        record.verify_status = "TAMPERED"
    elif sig_valid is False:
        record.verify_status = "INVALID"
    elif sig_valid is True or record.verify_status == "VALID":
        record.verify_status = "VALID"
    else:
        record.verify_status = "VALID" if record.signature_b64 else "PENDING"

    db.session.commit()
    MonitoringService().record_audit_log(
        user_id=g.current_user.id,
        username=g.current_user.username,
        action="FILE_VERIFY",
        level="INFO" if hash_match else "CRITICAL",
        ip_address=get_client_ip(),
        detail=f"Verified file #{record.id}: status={record.verify_status}, hash_match={hash_match}.",
    )

    return api_ok(
        {
            "file_id": record.id,
            "valid": record.verify_status == "VALID",
            "sha256_expected": record.sha256_hash,
            "sha256_actual": actual_hash,
            "hash_match": hash_match,
            "signature_valid": sig_valid,
            "verify_status": record.verify_status,
        },
        "File integrity verification complete.",
        200,
    )


@file_bp.get("/api/users/<username>/public-key")
@login_required
def get_user_public_key(username: str) -> tuple:
    """Look up active public keys for a recipient username."""
    target = User.query.filter_by(username=username.strip()).first()
    if target is None:
        return api_err("User not found.", 404, "USER_NOT_FOUND")

    algo = request.args.get("algorithm", "").strip().upper()
    query = KeyRecord.query.filter_by(user_id=target.id, status="active")
    if algo in {"RSA", "ECC"}:
        query = query.filter_by(algorithm=algo)
    keys = [k.to_dict() for k in query.order_by(KeyRecord.id.desc()).all()]
    if not keys:
        return api_err(
            "User has no active public key.", 404, "PUBLIC_KEY_NOT_FOUND"
        )

    return api_ok(
        {
            **keys[0],
            "username": target.username,
            "user_id": target.id,
            "public_key": keys[0],
            "keys": keys,
        },
        "User public key retrieved.",
        200,
    )
