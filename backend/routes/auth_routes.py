"""Authentication REST endpoints (/api/auth/*)."""

from __future__ import annotations

from flask import Blueprint, g, session

from backend.routes.helpers import (
    api_err,
    api_ok,
    get_client_ip,
    get_json_body,
    login_required,
)
from backend.services.auth_service import AuthError, AuthService

auth_bp = Blueprint("auth_api", __name__, url_prefix="/api/auth")


@auth_bp.post("/register")
def register() -> tuple:
    """Register a new standard user account."""
    body = get_json_body()
    username = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")
    email = body.get("email")

    try:
        user = AuthService().register_user(
            username=username,
            password=password,
            role="user",
            email=str(email) if email is not None else None,
            ip_address=get_client_ip(),
        )
        return api_ok({"user": user}, "User registered successfully.", 201)
    except AuthError as exc:
        return api_err(exc.message, exc.status_code, exc.error_code)


@auth_bp.post("/login")
def login() -> tuple:
    """Authenticate username/password and return Base64 session token."""
    body = get_json_body()
    username = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")

    try:
        result = AuthService().authenticate(
            username=username,
            password=password,
            ip_address=get_client_ip(),
        )
        return api_ok(result, "Login successful.", 200)
    except AuthError as exc:
        return api_err(exc.message, exc.status_code, exc.error_code)


@auth_bp.post("/logout")
@login_required
def logout() -> tuple:
    """Revoke active session token and clear matching Flask session keys."""
    AuthService().revoke_session(g.auth_token, ip_address=get_client_ip())
    if session.get("auth_token") == g.auth_token:
        session.pop("auth_token", None)
        session.pop("user", None)
    return api_ok({"revoked": True}, "Logged out successfully.", 200)


@auth_bp.get("/me")
@login_required
def me() -> tuple:
    """Return currently authenticated user's profile."""
    return api_ok({"user": g.current_user.to_dict()}, "Authenticated user.", 200)
