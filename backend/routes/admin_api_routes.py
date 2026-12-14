"""Admin user management, monitoring, audit logs, alerts, and steganography routes."""

from __future__ import annotations

import base64
import json
import tempfile
from pathlib import Path
from typing import Any

from flask import Blueprint, Response, g, request

from backend.models.models import FileRecord, KeyRecord, User, utcnow_naive
from backend.routes.helpers import (
    admin_required,
    api_err,
    api_ok,
    get_client_ip,
    get_json_body,
    login_required,
)
from backend.services.auth_service import AuthError, AuthService
from backend.services.monitoring_service import MonitoringService
from backend.services.stego_service import StegoService

admin_api_bp = Blueprint("admin_api", __name__)


@admin_api_bp.get("/api/admin/users")
@admin_required
def admin_list_users() -> tuple:
    """List user accounts with optional search query."""
    search = request.args.get("search", "")
    users = AuthService().list_users(search=search)
    return api_ok({"users": users}, "Users retrieved.", 200)


@admin_api_bp.post("/api/admin/users")
@admin_required
def admin_create_user() -> tuple:
    """Create a user or admin account from the Admin API."""
    body = get_json_body()
    username = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")
    role = str(body.get("role") or "user").strip().lower()
    email = body.get("email")

    try:
        user = AuthService().register_user(
            username=username,
            password=password,
            role=role,
            email=str(email) if email is not None else None,
            ip_address=get_client_ip(),
        )
        return api_ok({"user": user}, "User created.", 201)
    except AuthError as exc:
        return api_err(exc.message, exc.status_code, exc.error_code)


@admin_api_bp.patch("/api/admin/users/<int:user_id>")
@admin_required
def admin_update_user(user_id: int) -> tuple:
    """Update user role, active status, or unlock a temporarily locked account."""
    body = get_json_body()
    role = body.get("role")
    is_active = body.get("is_active")
    unlock = bool(body.get("unlock") or body.get("locked") is False)

    try:
        updated = AuthService().update_user(
            user_id=user_id,
            role=str(role).strip().lower() if role is not None else None,
            is_active=bool(is_active) if is_active is not None else None,
            unlock=unlock,
            actor=g.current_user,
            ip_address=get_client_ip(),
        )
        return api_ok({"user": updated}, "User updated.", 200)
    except AuthError as exc:
        return api_err(exc.message, exc.status_code, exc.error_code)


@admin_api_bp.get("/api/admin/monitoring")
@admin_required
def admin_monitoring() -> tuple:
    """Return live psutil CPU/RAM/network metrics and database KPI counts."""
    svc = MonitoringService()
    metrics = svc.collect_system_metrics()
    svc.check_thresholds_and_alert()

    now = utcnow_naive()
    locked_users = User.query.filter(User.locked_until > now).count()
    stats = {
        "total_users": User.query.count(),
        "locked_users": locked_users,
        "total_files": FileRecord.query.count(),
        "total_keys": KeyRecord.query.filter_by(status="active").count(),
    }
    return api_ok({"metrics": metrics, "stats": stats}, "Monitoring metrics retrieved.", 200)


@admin_api_bp.get("/api/admin/audit-logs")
@admin_required
def admin_audit_logs() -> Any:
    """Return filtered audit logs as JSON or downloadable CSV (?format=csv)."""
    action = request.args.get("action")
    level = request.args.get("level")
    username = request.args.get("username")
    raw_limit = request.args.get("limit", "100")
    try:
        limit = max(1, min(int(raw_limit), 1000))
    except ValueError:
        limit = 100

    svc = MonitoringService()
    if request.args.get("format", "").lower() == "csv":
        csv_data = svc.export_audit_logs_csv(
            action=action, level=level, username=username, limit=limit
        )
        return Response(
            csv_data,
            status=200,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": "attachment; filename=audit_logs.csv"},
        )

    logs = svc.list_audit_logs(
        limit=limit, action=action, level=level, username=username
    )
    return api_ok({"logs": logs, "total": len(logs)}, "Audit logs retrieved.", 200)


@admin_api_bp.get("/api/admin/alerts")
@admin_required
def admin_alerts() -> tuple:
    """Return rate-limited Telegram alert settings and recent alert history."""
    status_data = MonitoringService().get_alert_status()
    return api_ok(status_data, "Alert status retrieved.", 200)


@admin_api_bp.post("/api/stego/encode")
@login_required
def stego_encode() -> Any:
    """Embed secret payload (backup_key or watermark) into PNG image LSBs."""
    stego = StegoService()
    use_base64 = True

    if request.files and "image" in request.files:
        img_bytes = request.files["image"].read()
        form = request.form
        mode = str(form.get("mode") or "backup_key").strip()
        secret_raw: Any = form.get("secret") or form.get("payload") or ""
        if "use_base64" in form:
            use_base64 = str(form.get("use_base64")).lower() in {"1", "true", "yes"}
    else:
        body = get_json_body()
        if not body.get("image_b64"):
            return api_err(
                "Multipart 'image' or JSON 'image_b64' is required.",
                400,
                "INVALID_INPUT",
            )
        try:
            img_bytes = base64.b64decode(str(body["image_b64"]))
        except Exception:
            return api_err("Invalid Base64 image data.", 400, "INVALID_INPUT")
        mode = str(body.get("mode") or "backup_key").strip()
        secret_raw = body.get("secret") if "secret" in body else body.get("payload")
        if "use_base64" in body:
            use_base64 = bool(body["use_base64"])

    if not secret_raw:
        return api_err("Secret payload is required.", 400, "INVALID_INPUT")

    if use_base64:
        if isinstance(secret_raw, dict):
            payload_str = stego.encode_base64_payload(secret_raw)
        else:
            payload_str = stego.encode_base64_payload(
                {"mode": mode, "data": str(secret_raw)}
            )
        secret_bytes = payload_str.encode("utf-8")
    else:
        secret_bytes = (
            json.dumps(secret_raw).encode("utf-8")
            if isinstance(secret_raw, dict)
            else str(secret_raw).encode("utf-8")
        )

    with tempfile.TemporaryDirectory() as tmpdir:
        in_path = Path(tmpdir) / "cover.png"
        out_path = Path(tmpdir) / "stego.png"
        in_path.write_bytes(img_bytes)
        try:
            meta = stego.embed_lsb_png(
                str(in_path), secret_bytes, str(out_path), mode=mode
            )
        except Exception as exc:
            return api_err(str(exc), 400, "STEGO_ENCODE_FAILED")
        stego_bytes = out_path.read_bytes()

    MonitoringService().record_audit_log(
        user_id=g.current_user.id,
        username=g.current_user.username,
        action="STEGO_ENCODE",
        ip_address=get_client_ip(),
        detail=f"Embedded {meta['embedded_bytes']} B in PNG ({mode}).",
    )

    if request.args.get("format", "").lower() == "png":
        return Response(
            stego_bytes,
            status=200,
            mimetype="image/png",
            headers={"Content-Disposition": "attachment; filename=stego_output.png"},
        )

    return api_ok(
        {
            "stego_image_b64": base64.b64encode(stego_bytes).decode("ascii"),
            "mode": mode,
            "use_base64": use_base64,
            "embedded_bytes": meta["embedded_bytes"],
            "capacity_bytes": meta["capacity_bytes"],
            "utilization_percent": meta["utilization_percent"],
        },
        "Steganography encoding complete.",
        200,
    )


@admin_api_bp.post("/api/stego/decode")
@login_required
def stego_decode() -> tuple:
    """Extract hidden payload from PNG LSBs and optionally decode Base64 JSON."""
    stego = StegoService()
    decode_b64 = True

    if request.files and "image" in request.files:
        img_bytes = request.files["image"].read()
        raw_flag = request.form.get("decode_base64") or request.form.get("use_base64")
        if raw_flag is not None:
            decode_b64 = str(raw_flag).lower() in {"1", "true", "yes"}
    else:
        body = get_json_body()
        if not body.get("image_b64"):
            return api_err(
                "Multipart 'image' or JSON 'image_b64' is required.",
                400,
                "INVALID_INPUT",
            )
        try:
            img_bytes = base64.b64decode(str(body["image_b64"]))
        except Exception:
            return api_err("Invalid Base64 image data.", 400, "INVALID_INPUT")
        if "decode_base64" in body:
            decode_b64 = bool(body["decode_base64"])
        elif "use_base64" in body:
            decode_b64 = bool(body["use_base64"])

    with tempfile.TemporaryDirectory() as tmpdir:
        in_path = Path(tmpdir) / "stego.png"
        in_path.write_bytes(img_bytes)
        try:
            extracted = stego.extract_lsb_png(str(in_path))
        except Exception as exc:
            return api_err(str(exc), 400, "STEGO_DECODE_FAILED")

    raw_text = extracted.decode("utf-8", errors="replace")
    decoded_obj: Any = None
    if decode_b64:
        try:
            decoded_obj = stego.decode_base64_payload(raw_text)
        except Exception:
            decoded_obj = {"text": raw_text}
    else:
        decoded_obj = {"text": raw_text}

    MonitoringService().record_audit_log(
        user_id=g.current_user.id,
        username=g.current_user.username,
        action="STEGO_DECODE",
        ip_address=get_client_ip(),
        detail=f"Extracted {len(extracted)} B from stego PNG.",
    )

    return api_ok(
        {
            "decoded": decoded_obj,
            "decoded_payload": decoded_obj,
            "raw_text": raw_text,
            "raw_b64": base64.b64encode(extracted).decode("ascii"),
        },
        "Steganography decoding complete.",
        200,
    )
