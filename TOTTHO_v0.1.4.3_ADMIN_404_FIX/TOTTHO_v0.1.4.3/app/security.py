from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from functools import wraps
from flask import current_app, jsonify, session, g, request
from werkzeug.security import generate_password_hash, check_password_hash
from .db import get_db


STAFF_ALLOWED_PAGE_IDS = {52, 53, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 90, 91, 92}


def hash_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def make_otp() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(email: str, purpose: str, otp: str) -> str:
    secret = current_app.config["SECRET_KEY"].encode("utf-8")
    message = f"{email.strip().lower()}:{purpose}:{otp}".encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def password_is_strong(password: str) -> bool:
    return len(password) >= 8 and any(c.isalpha() for c in password) and any(c.isdigit() for c in password)


def configured_owner_email() -> str:
    """Return the single configured owner/Admin email; never infer from a request."""
    row = get_db().execute(
        "SELECT setting_value_json FROM site_settings WHERE setting_key='admin_owner_email'"
    ).fetchone()
    if row:
        try:
            value = json.loads(row["setting_value_json"])
            return str(value or "").strip().lower()
        except (TypeError, json.JSONDecodeError):
            return ""
    row = get_db().execute(
        "SELECT u.email FROM users u JOIN user_roles ur ON ur.user_id=u.id "
        "JOIN roles r ON r.id=ur.role_id WHERE r.name='admin' AND u.status='active' ORDER BY u.id LIMIT 1"
    ).fetchone()
    return str(row["email"] if row else "").lower()


def is_owner_admin(user) -> bool:
    return bool(user and "admin" in user.get("roles", []) and user.get("email", "").lower() == configured_owner_email())


def current_user():
    user_id = session.get("user_id")
    session_ref = session.get("session_ref")
    if not user_id or not session_ref:
        return None
    db = get_db()
    valid_session = db.execute(
        "SELECT 1 FROM auth_sessions WHERE user_id=? AND session_hash=? AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP",
        (user_id, session_ref),
    ).fetchone()
    if not valid_session:
        session.clear()
        return None
    user = db.execute(
        "SELECT u.id,u.email,u.status,p.display_name,p.username,p.bio,p.avatar_media_id,p.cover_media_id "
        "FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id=?",
        (user_id,),
    ).fetchone()
    if not user or user["status"] != "active":
        session.clear()
        return None
    roles = db.execute(
        "SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=? ORDER BY r.name",
        (user_id,),
    ).fetchall()
    result = dict(user)
    result["roles"] = [row["name"] for row in roles]
    return result


def login_user(user_id: int):
    session.clear()
    session.permanent = True
    session["csrf_token"] = secrets.token_urlsafe(32)
    token = secrets.token_urlsafe(48)
    token_hash = hash_token(token)
    db = get_db()
    db.execute(
        "INSERT INTO auth_sessions(user_id,session_hash,expires_at) VALUES(?,?,datetime('now','+14 days'))",
        (user_id, token_hash),
    )
    session["user_id"] = int(user_id)
    session["session_ref"] = token_hash


def logout_user():
    db = get_db()
    session_ref = session.get("session_ref")
    if session_ref:
        db.execute(
            "UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE session_hash=? AND revoked_at IS NULL",
            (session_ref,),
        )
    session.clear()


def staff_has_page(user_id: int, page_id: int) -> bool:
    return bool(get_db().execute(
        "SELECT 1 FROM staff_page_access WHERE user_id=? AND page_id=? LIMIT 1",
        (user_id, page_id),
    ).fetchone())


def staff_pages(user_id: int) -> list[int]:
    return [int(row[0]) for row in get_db().execute(
        "SELECT page_id FROM staff_page_access WHERE user_id=? ORDER BY page_id", (user_id,)
    ).fetchall()]


def staff_page_for_request() -> int | None:
    """Map each restricted admin API to the exact page whose access unlocks it."""
    path = request.path.rstrip("/") or "/"
    method = request.method.upper()

    # Article editor and list are deliberately separated: list/moderation is 56,
    # authoring/editing is 57.
    if path == "/api/v1/admin/articles/full" or (path.startswith("/api/v1/admin/articles/") and path.endswith("/full")):
        return 57
    if path == "/api/v1/admin/articles" or path.startswith("/api/v1/admin/articles/"):
        return 56

    # Video publishing is page 59; existing video management is page 58.
    if path == "/api/v1/admin/videos" and method == "POST":
        return 59
    if path == "/api/v1/admin/videos" or path.startswith("/api/v1/admin/videos/"):
        return 58

    # Main category creation/deletion is page 63; editing its details is page 64.
    if path == "/api/v1/admin/categories":
        return 63
    if path.startswith("/api/v1/admin/categories/"):
        if method == "PATCH":
            return 64
        return 63

    # Staff can upload only when an allowed editor/media task explicitly labels the upload.
    if path == "/api/v1/media/upload" and method == "POST":
        purpose = str(request.form.get("purpose", "general")).strip().lower()
        if purpose == "articles":
            return 57
        if purpose in {"general", "original", "processed", "thumbnails", "videos"}:
            return 71
        return None

    rules = (
        ("/api/v1/admin/contact-messages", 91),
        ("/api/v1/admin/deleted-account-emails", 90),
        ("/api/v1/admin/staff", 93),
        ("/api/v1/admin/subcategories", 92),
        ("/api/v1/admin/security", 88),
        ("/api/v1/admin/tags", 65),
        ("/api/v1/admin/media", 71),
        ("/api/v1/admin/comments", 60),
        ("/api/v1/admin/reports", 62),
        ("/api/v1/admin/users", 52),
        ("/api/v1/admin/homepage", 67),
        ("/api/v1/admin/banners", 66),
        ("/api/v1/admin/navigation", 68),
        ("/api/v1/admin/footer", 69),
        ("/api/v1/admin/static-pages", 70),
        ("/api/v1/admin/settings", 82),
        ("/api/v1/admin/sitemap", 74),
    )
    for prefix, page_id in rules:
        if path == prefix or path.startswith(prefix + "/"):
            if prefix == "/api/v1/admin/users" and path != prefix:
                return 53
            return page_id
    return None


def api_login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            return jsonify({"ok": False, "error": {"code": "AUTH_REQUIRED", "message": "লগইন করতে হবে।"}}), 401
        # Re-check the owner identity on every API request as well as on page
        # rendering. This invalidates old Admin sessions that predate the owner lock.
        if "admin" in user.get("roles", []) and not is_owner_admin(user):
            return jsonify({"ok": False, "error": {"code": "OWNER_ONLY", "message": "এই Admin API শুধু অনুমোদিত মূল Admin ইমেইল দিয়ে ব্যবহার করা যাবে।"}}), 403
        if "staff" in user.get("roles", []):
            page_id = staff_page_for_request()
            if page_id is None or not staff_has_page(user["id"], page_id):
                return jsonify({"ok": False, "error": {"code": "STAFF_SCOPE_DENIED", "message": "এই নির্দিষ্ট পেজ/কাজের জন্য আপনার অনুমতি নেই।"}}), 403
        return fn(*args, **kwargs)
    return wrapped


def role_required(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            user = current_user()
            if getattr(g, "bootstrap_admin", False) and "admin" in allowed_roles:
                return fn(*args, **kwargs)
            if not user:
                return jsonify({"ok": False, "error": {"code": "AUTH_REQUIRED", "message": "লগইন করতে হবে।"}}), 401
            roles = set(user.get("roles", []))
            if "admin" in allowed_roles and "admin" in roles:
                if not is_owner_admin(user):
                    return jsonify({"ok": False, "error": {"code": "OWNER_ONLY", "message": "এই Admin Control শুধু অনুমোদিত মূল Admin ইমেইল দিয়ে ব্যবহার করা যাবে।"}}), 403
                return fn(*args, **kwargs)
            if "admin" in allowed_roles and "staff" in roles:
                page_id = staff_page_for_request()
                if page_id is not None and staff_has_page(user["id"], page_id):
                    return fn(*args, **kwargs)
                return jsonify({"ok": False, "error": {"code": "STAFF_SCOPE_DENIED", "message": "এই নির্দিষ্ট পেজ/কাজের জন্য আপনার অনুমতি নেই।"}}), 403
            if not roles.intersection(allowed_roles):
                return jsonify({"ok": False, "error": {"code": "FORBIDDEN", "message": "এই কাজের অনুমতি নেই।"}}), 403
            return fn(*args, **kwargs)
        return wrapped
    return decorator


def permission_required(permission_code: str):
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                return jsonify({"ok": False, "error": {"code": "AUTH_REQUIRED", "message": "লগইন করতে হবে।"}}), 401
            db = get_db()
            found = db.execute(
                "SELECT 1 FROM user_roles ur JOIN role_permissions rp ON rp.role_id=ur.role_id "
                "JOIN permissions p ON p.id=rp.permission_id WHERE ur.user_id=? AND p.code=? LIMIT 1",
                (user["id"], permission_code),
            ).fetchone()
            if not found:
                return jsonify({"ok": False, "error": {"code": "FORBIDDEN", "message": "এই কাজের অনুমতি নেই।"}}), 403
            return fn(*args, **kwargs)
        return wrapped
    return decorator
