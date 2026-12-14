"""Asymmetric keys, digital signature, hybrid encryption, and benchmark routes (/api/crypto/*)."""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from flask import Blueprint, g, request

from backend.models.models import KeyRecord, User, compute_pem_fingerprint, db
from backend.routes.helpers import (
    api_err,
    api_ok,
    get_client_ip,
    get_json_body,
    login_required,
)
from backend.services.ecc_hybrid_service import ECCHybridService
from backend.services.monitoring_service import MonitoringService
from backend.services.rsa_service import RSAService

crypto_bp = Blueprint("crypto_api", __name__, url_prefix="/api/crypto")

# Ephemeral in-memory key cache for Desktop UI key_id workflows (never persisted to DB).
_EPHEMERAL_SESSION_KEYS: dict[tuple[int, int], str] = {}


def _resolve_private_key_pem(body: dict[str, Any]) -> str | None:
    """Resolve private key PEM from explicit body fields or current-session cache."""
    explicit = body.get("private_key_pem") or body.get("private_key")
    if explicit:
        return str(explicit)
    key_id = body.get("key_id")
    if key_id is not None:
        return _EPHEMERAL_SESSION_KEYS.get((g.current_user.id, int(key_id)))
    return None


def _decode_input_bytes(body: dict[str, Any]) -> bytes:
    """Resolve raw bytes from data_b64, data, or digest_hex fields."""
    if body.get("data_b64"):
        return base64.b64decode(str(body["data_b64"]))
    if "data" in body and body["data"] is not None:
        return str(body["data"]).encode("utf-8")
    if body.get("digest_hex"):
        return str(body["digest_hex"]).encode("utf-8")
    raise ValueError("Input 'data', 'data_b64', or 'digest_hex' is required.")


@crypto_bp.get("/keys")
@login_required
def list_keys() -> tuple:
    """List public keys (admin sees all unless scope=mine; users see own or ?username)."""
    username = request.args.get("username", "").strip()
    algo = request.args.get("algorithm", "").strip().upper()
    scope = request.args.get("scope", "").strip().lower()

    query = KeyRecord.query.order_by(KeyRecord.id.desc())
    if username:
        target = User.query.filter_by(username=username).first()
        if target is None:
            return api_err("User not found.", 404, "USER_NOT_FOUND")
        query = query.filter_by(user_id=target.id)
    elif g.current_user.role != "admin" or scope == "mine":
        query = query.filter_by(user_id=g.current_user.id)

    if algo in {"RSA", "ECC"}:
        query = query.filter_by(algorithm=algo)

    records = [rec.to_dict() for rec in query.all()]
    return api_ok({"keys": records}, "Keys retrieved.", 200)


@crypto_bp.post("/keys")
@login_required
def generate_key() -> tuple:
    """Generate an RSA or ECC keypair and persist public KeyRecord."""
    body = get_json_body()
    algo = str(body.get("algorithm") or "RSA").strip().upper()

    if algo == "RSA":
        bits = int(body.get("key_size") or body.get("bits") or 2048)
        try:
            kp = RSAService().generate_keypair(bits=bits)
        except ValueError as exc:
            return api_err(str(exc), 400, "INVALID_KEY_SIZE")
        size_or_curve = str(bits)
    elif algo == "ECC":
        curve = str(
            body.get("curve") or body.get("key_size_or_curve") or "SECP256R1"
        ).strip()
        try:
            kp = ECCHybridService().generate_ecc_keypair(curve=curve)
        except ValueError as exc:
            return api_err(str(exc), 400, "INVALID_CURVE")
        size_or_curve = kp["curve"]
    else:
        return api_err("Algorithm must be 'RSA' or 'ECC'.", 400, "UNSUPPORTED_ALGORITHM")

    record = KeyRecord(
        user_id=g.current_user.id,
        algorithm=algo,
        key_size_or_curve=size_or_curve,
        public_key_pem=kp["public_key_pem"],
        fingerprint=kp["fingerprint"],
        status="active",
    )
    db.session.add(record)
    db.session.commit()
    _EPHEMERAL_SESSION_KEYS[(g.current_user.id, record.id)] = kp["private_key_pem"]

    MonitoringService().record_audit_log(
        user_id=g.current_user.id,
        username=g.current_user.username,
        action="KEY_GENERATE",
        ip_address=get_client_ip(),
        detail=f"Generated {algo} ({size_or_curve}) key {kp['fingerprint'][:23]}...",
    )

    return api_ok(
        {
            "key_record": record.to_dict(),
            "algorithm": algo,
            "public_key_pem": kp["public_key_pem"],
            "private_key_pem": kp["private_key_pem"],
            "fingerprint": kp["fingerprint"],
        },
        f"{algo} keypair generated.",
        201,
    )


@crypto_bp.post("/keys/export")
@login_required
def export_private_key() -> tuple:
    """Encrypt a private key with a passphrase and return JSON bundle."""
    body = get_json_body()
    priv_key = _resolve_private_key_pem(body)
    passphrase = str(body.get("passphrase") or body.get("password") or "")
    if not passphrase:
        return api_err("Passphrase is required.", 400, "INVALID_INPUT")
    if not priv_key:
        return api_err(
            "private_key_pem is required (or generate a new key in this session).",
            400,
            "PRIVATE_KEY_REQUIRED",
        )
    try:
        bundle = RSAService().export_private_key(priv_key, passphrase)
    except ValueError as exc:
        return api_err(str(exc), 400, "EXPORT_FAILED")
    return api_ok(
        {**bundle, "encrypted_bundle": bundle},
        "Private key encrypted for export.",
        200,
    )


@crypto_bp.post("/keys/import")
@login_required
def import_private_key() -> tuple:
    """Decrypt a passphrase-protected private key JSON bundle."""
    body = get_json_body()
    bundle = (
        body.get("encrypted_bundle")
        or body.get("bundle")
        or body.get("key_data")
    )
    if isinstance(bundle, dict) and isinstance(bundle.get("encrypted_bundle"), dict):
        bundle = bundle["encrypted_bundle"]
    passphrase = str(body.get("passphrase") or body.get("password") or "")
    if not bundle or not passphrase:
        return api_err(
            "Both encrypted_bundle and passphrase are required.",
            400,
            "INVALID_INPUT",
        )
    try:
        key_dict = RSAService().import_private_key(bundle, passphrase)
    except ValueError as exc:
        return api_err(str(exc), 400, "INVALID_PASSPHRASE")

    registered_record = None
    if body.get("register_public") and key_dict.get("private_key_pem"):
        try:
            priv_obj = serialization.load_pem_private_key(
                key_dict["private_key_pem"].encode("utf-8"), password=None
            )
            pub_pem = (
                priv_obj.public_key()
                .public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                .decode("utf-8")
            )
            if isinstance(priv_obj, rsa.RSAPrivateKey):
                algo, size_or_curve = "RSA", str(priv_obj.key_size)
            elif isinstance(priv_obj, ec.EllipticCurvePrivateKey):
                algo, size_or_curve = "ECC", priv_obj.curve.name.upper()
            else:
                algo, size_or_curve = "UNKNOWN", "unknown"

            rec = KeyRecord(
                user_id=g.current_user.id,
                algorithm=algo,
                key_size_or_curve=size_or_curve,
                public_key_pem=pub_pem,
                fingerprint=compute_pem_fingerprint(pub_pem),
                status="active",
            )
            db.session.add(rec)
            db.session.commit()
            registered_record = rec.to_dict()
        except Exception:
            pass

    return api_ok(
        {"private_key": key_dict, "key_record": registered_record},
        "Private key imported successfully.",
        200,
    )


@crypto_bp.post("/keys/<int:key_id>/revoke")
@login_required
def revoke_key(key_id: int) -> tuple:
    """Revoke an active public KeyRecord owned by the user or an admin."""
    record = db.session.get(KeyRecord, key_id)
    if record is None:
        return api_err("Key record not found.", 404, "KEY_NOT_FOUND")
    if record.user_id != g.current_user.id and g.current_user.role != "admin":
        return api_err("Not authorized to revoke this key.", 403, "FORBIDDEN")

    record.status = "revoked"
    db.session.commit()

    MonitoringService().record_audit_log(
        user_id=g.current_user.id,
        username=g.current_user.username,
        action="KEY_REVOKE",
        level="WARNING",
        ip_address=get_client_ip(),
        detail=f"Revoked {record.algorithm} key #{record.id} ({record.fingerprint[:23]}...).",
    )
    return api_ok({"key_record": record.to_dict()}, "Key revoked.", 200)


@crypto_bp.post("/sign")
@login_required
def sign_payload() -> tuple:
    """Sign data/digest using RSA or ECC private key PEM."""
    body = get_json_body()
    priv_pem = _resolve_private_key_pem(body)
    if not priv_pem:
        return api_err(
            "private_key_pem is required (or generate a new key in this session).",
            400,
            "PRIVATE_KEY_REQUIRED",
        )
    try:
        raw_bytes = _decode_input_bytes(body)
    except ValueError as exc:
        return api_err(str(exc), 400, "INVALID_INPUT")

    algo = str(body.get("algorithm") or "").strip().upper()
    if not algo:
        algo = "ECC" if "ECC" in str(priv_pem).upper() or "EC PRIVATE KEY" in str(priv_pem).upper() else "RSA"
        try:
            loaded = serialization.load_pem_private_key(
                str(priv_pem).encode("utf-8"), password=None
            )
            if isinstance(loaded, ec.EllipticCurvePrivateKey):
                algo = "ECC"
        except Exception:
            pass

    try:
        if algo == "ECC":
            sig = ECCHybridService().ecdsa_sign(raw_bytes, str(priv_pem))
        else:
            algo = "RSA"
            sig = RSAService().sign_bytes(raw_bytes, str(priv_pem))
    except ValueError as exc:
        return api_err(str(exc), 400, "SIGN_FAILED")

    return api_ok(
        {
            "algorithm": algo,
            "signature_b64": base64.b64encode(sig).decode("ascii"),
            "digest_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        },
        "Payload signed.",
        200,
    )


@crypto_bp.post("/verify")
@login_required
def verify_payload() -> tuple:
    """Verify RSA or ECC signature over data/digest."""
    body = get_json_body()
    sig_b64 = str(body.get("signature_b64") or "")
    if not sig_b64:
        return api_err("signature_b64 is required.", 400, "INVALID_INPUT")

    pub_pem = body.get("public_key_pem") or body.get("public_key")
    algo = str(body.get("algorithm") or "").strip().upper()
    if not pub_pem and body.get("key_id"):
        rec = db.session.get(KeyRecord, int(body["key_id"]))
        if rec is None:
            return api_err("Key record not found.", 404, "KEY_NOT_FOUND")
        pub_pem = rec.public_key_pem
        algo = algo or rec.algorithm
    if not pub_pem:
        return api_err("public_key_pem or key_id is required.", 400, "INVALID_INPUT")

    try:
        raw_bytes = _decode_input_bytes(body)
        sig_bytes = base64.b64decode(sig_b64)
    except Exception as exc:
        return api_err(f"Invalid payload or signature Base64: {exc}", 400, "INVALID_INPUT")

    if not algo:
        try:
            loaded = serialization.load_pem_public_key(str(pub_pem).encode("utf-8"))
            algo = "ECC" if isinstance(loaded, ec.EllipticCurvePublicKey) else "RSA"
        except Exception:
            algo = "ECC" if "ECC" in str(pub_pem).upper() else "RSA"

    if algo == "ECC":
        valid = ECCHybridService().ecdsa_verify(raw_bytes, sig_bytes, str(pub_pem))
    else:
        valid = RSAService().verify_bytes(raw_bytes, sig_bytes, str(pub_pem))

    return api_ok(
        {"valid": bool(valid), "algorithm": algo},
        "Signature valid." if valid else "Signature invalid.",
        200,
    )


@crypto_bp.post("/hybrid/encrypt")
@login_required
def hybrid_encrypt() -> tuple:
    """Encrypt payload with AES-256-GCM and wrap AES key via recipient RSA or ECC public key."""
    body = get_json_body()
    if body.get("plaintext_b64"):
        plaintext = base64.b64decode(str(body["plaintext_b64"]))
    elif "plaintext" in body and body["plaintext"] is not None:
        plaintext = str(body["plaintext"]).encode("utf-8")
    else:
        return api_err("plaintext or plaintext_b64 is required.", 400, "INVALID_INPUT")

    scheme = str(body.get("scheme") or "").strip().upper()
    pub_pem = (
        body.get("recipient_public_key_pem")
        or body.get("recipient_public_key")
        or body.get("public_key_pem")
    )
    if not pub_pem and body.get("key_id"):
        rec = db.session.get(KeyRecord, int(body["key_id"]))
        if rec is None or rec.status != "active":
            return api_err("Active key record not found.", 404, "KEY_NOT_FOUND")
        pub_pem = rec.public_key_pem
        scheme = scheme or rec.algorithm
    elif not pub_pem and body.get("recipient_username"):
        target = User.query.filter_by(
            username=str(body["recipient_username"]).strip()
        ).first()
        if target is None:
            return api_err("Recipient user not found.", 404, "USER_NOT_FOUND")
        q = KeyRecord.query.filter_by(user_id=target.id, status="active")
        if scheme in {"RSA", "ECC"}:
            q = q.filter_by(algorithm=scheme)
        rec = q.order_by(KeyRecord.id.desc()).first()
        if rec is None:
            return api_err(
                "Recipient has no active matching public key.", 404, "KEY_NOT_FOUND"
            )
        pub_pem = rec.public_key_pem
        scheme = scheme or rec.algorithm

    if not pub_pem:
        return api_err(
            "recipient_public_key_pem, key_id, or recipient_username is required.",
            400,
            "INVALID_INPUT",
        )
    if not scheme:
        try:
            loaded = serialization.load_pem_public_key(str(pub_pem).encode("utf-8"))
            scheme = "ECC" if isinstance(loaded, ec.EllipticCurvePublicKey) else "RSA"
        except Exception:
            scheme = "ECC" if "ECC" in str(pub_pem).upper() else "RSA"

    try:
        bundle = ECCHybridService().hybrid_encrypt_bytes(
            plaintext, str(pub_pem), scheme=scheme
        )
    except ValueError as exc:
        return api_err(str(exc), 400, "HYBRID_ENCRYPT_FAILED")

    return api_ok(
        {**bundle, "scheme": scheme, "encrypted_bundle": bundle},
        "Hybrid encryption complete.",
        200,
    )


@crypto_bp.post("/hybrid/decrypt")
@login_required
def hybrid_decrypt() -> tuple:
    """Unwrap AES key with recipient private key and decrypt hybrid payload."""
    body = get_json_body()
    priv_pem = _resolve_private_key_pem(body)
    bundle = body.get("encrypted_bundle") or body
    if not priv_pem:
        return api_err(
            "private_key_pem is required (or generate a new key in this session).",
            400,
            "PRIVATE_KEY_REQUIRED",
        )
    if not bundle.get("ciphertext_b64"):
        return api_err(
            "encrypted_bundle with ciphertext_b64 is required.",
            400,
            "INVALID_INPUT",
        )
    try:
        plain_bytes = ECCHybridService().hybrid_decrypt_bytes(bundle, str(priv_pem))
    except Exception as exc:
        return api_err(f"Hybrid decryption failed: {exc}", 400, "HYBRID_DECRYPT_FAILED")

    try:
        plain_text: str | None = plain_bytes.decode("utf-8")
    except UnicodeDecodeError:
        plain_text = None

    return api_ok(
        {
            "plaintext": plain_text,
            "plaintext_b64": base64.b64encode(plain_bytes).decode("ascii"),
        },
        "Hybrid decryption complete.",
        200,
    )


@crypto_bp.get("/benchmark")
@login_required
def benchmark_crypto() -> tuple:
    """Run RSA vs ECC keygen/sign/verify benchmark and return tabular rows."""
    raw_iters = request.args.get("iterations", "2")
    try:
        iters = max(1, min(int(raw_iters), 10))
    except ValueError:
        iters = 2
    rows = ECCHybridService().benchmark_rsa_vs_ecc(iterations=iters)
    return api_ok(
        {"benchmarks": rows, "rows": rows},
        "RSA vs ECC benchmark complete.",
        200,
    )
