"""Server-rendered Web UI routes for Cipher Lab and Admin Portal."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import (
    Blueprint,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from backend.services.auth_service import AuthError, AuthService

web_admin_bp = Blueprint("web_admin", __name__)


def _auth_service() -> AuthService:
    """Instantiate AuthService per request."""
    return AuthService()


def _resolve_current_user() -> dict[str, Any] | None:
    """Validate Flask session token and return safe user dict or None."""
    token = session.get("auth_token")
    if not isinstance(token, str) or not token.strip():
        return None
    payload = _auth_service().validate_session(token.strip())
    if payload is None:
        session.pop("auth_token", None)
        session.pop("user", None)
        return None
    user_dict = payload.get("user")
    if isinstance(user_dict, dict):
        session["user"] = user_dict
        return user_dict
    return None


def _base_context(active_page: str, current_user: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build shared template context for base layout."""
    return {
        "active_page": active_page,
        "current_user": current_user,
        "is_https": bool(request.is_secure),
    }


def _map_login_error(exc: AuthError) -> tuple[str, str, int]:
    """Translate AuthError into a clear Vietnamese message for the login form."""
    if exc.status_code == 423 or exc.error_code == "ACCOUNT_LOCKED":
        return (
            "Tài khoản đang bị tạm khóa do nhập sai mật khẩu nhiều lần. Vui lòng chờ hết thời gian khóa hoặc nhờ quản trị viên mở khóa.",
            "ACCOUNT_LOCKED",
            423,
        )
    if exc.status_code == 403 or exc.error_code == "ACCOUNT_DISABLED":
        return (
            "Tài khoản này đã bị vô hiệu hóa. Liên hệ quản trị viên để kích hoạt lại.",
            "ACCOUNT_DISABLED",
            403,
        )
    return (
        "Tên đăng nhập hoặc mật khẩu không chính xác.",
        exc.error_code or "INVALID_CREDENTIALS",
        401,
    )


def admin_web_required(view_func: Callable[..., Any]) -> Callable[..., Any]:
    """Require an active Flask session token belonging to an admin user."""

    @wraps(view_func)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        user_dict = _resolve_current_user()
        if user_dict is None:
            flash("Vui lòng đăng nhập bằng tài khoản quản trị viên.", "warning")
            return redirect(url_for("web_admin.admin_login"))
        if user_dict.get("role") != "admin":
            flash("Truy cập bị từ chối: yêu cầu quyền admin.", "error")
            return redirect(url_for("web_admin.admin_login"))
        return view_func(current_user=user_dict, *args, **kwargs)

    return wrapped


@web_admin_bp.route("/", methods=["GET"])
def index() -> Any:
    """Redirect root URL directly to the interactive Cipher Lab."""
    return redirect(url_for("web_admin.cipher_lab"))


@web_admin_bp.route("/cipher-lab", methods=["GET"])
def cipher_lab() -> Any:
    """Render public Cipher Lab page while displaying logged-in user info if any."""
    user_dict = _resolve_current_user()
    return render_template("cipher_lab.html", **_base_context("cipher_lab", user_dict))


@web_admin_bp.route("/admin/login", methods=["GET", "POST"])
def admin_login() -> Any:
    """Render and process admin login form backed by AuthService."""
    if request.method == "GET":
        existing_user = _resolve_current_user()
        if existing_user is not None and existing_user.get("role") == "admin":
            return redirect(url_for("web_admin.admin_dashboard"))
        return render_template(
            "admin/login.html",
            **_base_context("login", existing_user),
            username="",
            error_message=None,
            error_code=None,
        )

    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    auth = _auth_service()
    client_ip = request.remote_addr or ""

    if not username or not password:
        return (
            render_template(
                "admin/login.html",
                **_base_context("login", None),
                username=username,
                error_message="Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu.",
                error_code="INVALID_INPUT",
            ),
            400,
        )

    try:
        result = auth.authenticate(username, password, ip_address=client_ip)
    except AuthError as exc:
        msg, err_code, status_code = _map_login_error(exc)
        return (
            render_template(
                "admin/login.html",
                **_base_context("login", None),
                username=username,
                error_message=msg,
                error_code=err_code,
            ),
            status_code,
        )

    user_dict = result.get("user") or {}
    token = result.get("token") or ""
    if user_dict.get("role") != "admin":
        if token:
            auth.revoke_session(token, ip_address=client_ip)
        session.pop("auth_token", None)
        session.pop("user", None)
        return (
            render_template(
                "admin/login.html",
                **_base_context("login", None),
                username=username,
                error_message="Tài khoản hợp lệ nhưng không có quyền quản trị (yêu cầu role 'admin').",
                error_code="FORBIDDEN_ROLE",
            ),
            403,
        )

    session["auth_token"] = token
    session["user"] = user_dict
    flash("Đăng nhập quản trị thành công.", "success")
    return redirect(url_for("web_admin.admin_dashboard"))


@web_admin_bp.route("/admin/logout", methods=["GET", "POST"])
def admin_logout() -> Any:
    """Revoke active session token, clear Flask session, and redirect to login."""
    token = session.get("auth_token")
    if isinstance(token, str) and token.strip():
        _auth_service().revoke_session(
            token.strip(), ip_address=request.remote_addr or ""
        )
    session.clear()
    flash("Đã đăng xuất khỏi phiên làm việc.", "info")
    return redirect(url_for("web_admin.admin_login"))


@web_admin_bp.route("/admin/dashboard", methods=["GET"])
@admin_web_required
def admin_dashboard(current_user: dict[str, Any]) -> Any:
    """Render real-time system monitoring and alert dashboard."""
    return render_template(
        "admin/dashboard.html", **_base_context("dashboard", current_user)
    )


@web_admin_bp.route("/admin/users", methods=["GET"])
@admin_web_required
def admin_users(current_user: dict[str, Any]) -> Any:
    """Render user management and lockout unlock page."""
    return render_template(
        "admin/users.html", **_base_context("users", current_user)
    )


@web_admin_bp.route("/admin/keys", methods=["GET"])
@admin_web_required
def admin_keys(current_user: dict[str, Any]) -> Any:
    """Render RSA/ECC public key inventory and revocation page."""
    return render_template("admin/keys.html", **_base_context("keys", current_user))


@web_admin_bp.route("/admin/files", methods=["GET"])
@admin_web_required
def admin_files(current_user: dict[str, Any]) -> Any:
    """Render Zero-Knowledge ciphertext file vault and share management page."""
    return render_template(
        "admin/files.html", **_base_context("files", current_user)
    )


@web_admin_bp.route("/admin/audit-logs", methods=["GET"])
@admin_web_required
def admin_audit_logs(current_user: dict[str, Any]) -> Any:
    """Render security audit log viewer with filters and CSV export."""
    return render_template(
        "admin/audit_logs.html", **_base_context("audit_logs", current_user)
    )
