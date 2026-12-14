"""Shared JSON response helpers and authentication decorators for API routes."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import Response, g, jsonify, request

from backend.services.auth_service import AuthService


def api_ok(
    data: Any = None, message: str = "OK", status_code: int = 200
) -> tuple[Response, int]:
    """Return standardized success JSON envelope."""
    return (
        jsonify(
            {
                "success": True,
                "message": message,
                "data": data,
                "error_code": None,
            }
        ),
        status_code,
    )


def api_err(
    message: str,
    status_code: int = 400,
    error_code: str = "BAD_REQUEST",
    data: Any = None,
) -> tuple[Response, int]:
    """Return standardized error JSON envelope."""
    return (
        jsonify(
            {
                "success": False,
                "message": message,
                "data": data,
                "error_code": error_code,
            }
        ),
        status_code,
    )


def get_client_ip() -> str:
    """Resolve client IP address for audit logging."""
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or request.remote_addr or "127.0.0.1"


def get_json_body() -> dict[str, Any]:
    """Parse JSON request body safely as a dictionary."""
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else {}


def _authenticate_current_request() -> tuple[Response, int] | None:
    """Populate g.current_user from Bearer token or Flask session auth_token."""
    auth_svc = AuthService()
    token = auth_svc.extract_token_from_request()
    if not token:
        return api_err("Authentication required.", 401, "UNAUTHORIZED")

    session_info = auth_svc.validate_session(token)
    if session_info is None:
        return api_err("Invalid or expired session token.", 401, "UNAUTHORIZED")

    user = auth_svc.get_user_by_id(session_info["user_id"])
    if user is None or not user.is_active:
        return api_err("User account unavailable.", 401, "UNAUTHORIZED")

    g.current_user = user
    g.auth_token = token
    g.session_info = session_info
    return None


def login_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Require valid Bearer token or Flask session authentication."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        err = _authenticate_current_request()
        if err is not None:
            return err
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Require authenticated user with role == 'admin'."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        err = _authenticate_current_request()
        if err is not None:
            return err
        if g.current_user.role != "admin":
            return api_err("Administrator privileges required.", 403, "FORBIDDEN")
        return fn(*args, **kwargs)

    return wrapper
