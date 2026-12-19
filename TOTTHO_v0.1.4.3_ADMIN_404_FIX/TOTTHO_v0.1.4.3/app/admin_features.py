from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from functools import wraps

from flask import abort, current_app, g, jsonify, redirect, request, session, url_for
from werkzeug.security import generate_password_hash, check_password_hash

from .db import get_db
from .security import current_user, login_user, role_required, is_owner_admin, configured_owner_email, STAFF_ALLOWED_PAGE_IDS


def _json_body():
    return request.get_json(silent=True) or {}


def _ok(data=None, message="সংরক্ষণ হয়েছে।", status=200):
    return jsonify({"ok": True, "data": data or {}, "message": message}), status


def _err(message, status=400):
    return jsonify({"ok": False, "error": {"message": message, "code": "BAD_REQUEST"}}), status


def _fernet():
    try:
        from cryptography.fernet import Fernet
    except ImportError as exc:
        raise RuntimeError("Encrypted settings dependency is not installed. Run setup.bat again.") from exc
    key = base64.urlsafe_b64encode(hashlib.sha256(current_app.config["SECRET_KEY"].encode("utf-8")).digest())
    return Fernet(key)


def _get_runtime():
    db = get_db()
    row = db.execute("SELECT setting_value_json FROM site_settings WHERE setting_key='runtime_nonsecret'").fetchone()
    nonsecret = json.loads(row[0]) if row else {}
    row = db.execute("SELECT setting_value_json FROM site_settings WHERE setting_key='runtime_secret_blob'").fetchone()
    secret = {}
    if row:
        try:
            token = json.loads(row[0]).get("ciphertext", "")
            if token:
                secret = json.loads(_fernet().decrypt(token.encode()).decode())
        except Exception:
            current_app.logger.exception("Runtime secrets could not be decrypted; check the instance secret key.")
    return nonsecret, secret


def runtime_public_config():
    nonsecret, secret = _get_runtime()
    cfg = {
        "SMTP_HOST": current_app.config.get("SMTP_HOST", ""),
        "SMTP_PORT": current_app.config.get("SMTP_PORT", 587),
        "SMTP_USER": current_app.config.get("SMTP_USER", ""),
        "SMTP_FROM": current_app.config.get("SMTP_FROM", ""),
        "SMTP_USE_TLS": current_app.config.get("SMTP_USE_TLS", True),
        "DEV_SHOW_OTP": current_app.config.get("DEV_SHOW_OTP", True),
        "GOOGLE_CLIENT_ID": current_app.config.get("GOOGLE_CLIENT_ID", ""),
        "FACEBOOK_APP_ID": "",
        "CUSTOM_API_NAME": "",
        "CUSTOM_API_ENDPOINT": "",
        "CUSTOM_API_CONFIG": "{}",
        "TRANSLATION_PROVIDER": "none",
        "TRANSLATION_ENDPOINT": "",
        "TRANSLATION_API_KEY_SET": bool(secret.get("TRANSLATION_API_KEY")),
        "NAMED_API_SECRET_NAMES": sorted((secret.get("NAMED_API_SECRETS") or {}).keys()),
        "OTP_TTL_MINUTES": current_app.config.get("OTP_TTL_MINUTES", 10),
        "OTP_MAX_ATTEMPTS": current_app.config.get("OTP_MAX_ATTEMPTS", 5),
        "OTP_RESEND_SECONDS": current_app.config.get("OTP_RESEND_SECONDS", 30),
        "MAX_UPLOAD_MB": max(1, int(current_app.config.get("MAX_CONTENT_LENGTH", 8*1024*1024)) // (1024*1024)),
        "SESSION_COOKIE_SECURE": current_app.config.get("SESSION_COOKIE_SECURE", False),
        "APP_HOST": current_app.config.get("RUN_HOST", "127.0.0.1"),
        "APP_PORT": current_app.config.get("RUN_PORT", 5000),
        "APP_DEBUG": current_app.config.get("RUN_DEBUG", False),
    }
    cfg.update(nonsecret)
    for key in ("SMTP_PASSWORD", "GOOGLE_CLIENT_SECRET", "FACEBOOK_APP_SECRET", "CUSTOM_API_SECRET"):
        cfg[key + "_SET"] = bool(secret.get(key))
    # Never return a secret to the browser, even to the administrator.
    return cfg


def _save_runtime(payload):
    db = get_db()
    nonsecret, secret = _get_runtime()
    allowed_nonsecret = {
        "SMTP_HOST": (250, str), "SMTP_PORT": (int, int), "SMTP_USER": (250, str),
        "SMTP_FROM": (250, str), "SMTP_USE_TLS": (bool, bool), "DEV_SHOW_OTP": (bool, bool),
        "GOOGLE_CLIENT_ID": (500, str), "FACEBOOK_APP_ID": (250, str),
        "CUSTOM_API_NAME": (100, str), "CUSTOM_API_ENDPOINT": (1000, str),
        "CUSTOM_API_CONFIG": (10000, str),
        "TRANSLATION_PROVIDER": (30, str), "TRANSLATION_ENDPOINT": (1000, str),
    }
    allowed_secret = {"SMTP_PASSWORD", "GOOGLE_CLIENT_SECRET", "FACEBOOK_APP_SECRET", "CUSTOM_API_SECRET", "TRANSLATION_API_KEY"}
    for key, value in payload.items():
        if key in allowed_nonsecret:
            maxlen, expected = allowed_nonsecret[key]
            if key in {"SMTP_PORT"}:
                try: nonsecret[key] = max(1, min(65535, int(value)))
                except (TypeError, ValueError): return False, "SMTP Port সঠিক সংখ্যা হতে হবে।"
            elif expected is bool:
                nonsecret[key] = bool(value)
            elif expected is str:
                clean_value = str(value or "").strip()[:maxlen]
                if key == "TRANSLATION_PROVIDER" and clean_value not in {"none", "google", "libretranslate"}:
                    return False, "Translation Provider সঠিক নয়।"
                if key == "TRANSLATION_ENDPOINT" and clean_value and not clean_value.startswith(("https://", "http://127.0.0.1", "http://localhost")):
                    return False, "Translation Endpoint অবশ্যই HTTPS হতে হবে (Localhost ব্যতিক্রম)।"
                nonsecret[key] = clean_value
        elif key in allowed_secret:
            value = str(value or "")
            if value.strip(): secret[key] = value[:4000]
        elif key == "NAMED_API_SECRETS" and isinstance(value, dict):
            named = dict(secret.get("NAMED_API_SECRETS") or {})
            for api_name, api_secret in list(value.items())[:50]:
                clean_name = re.sub(r"[^A-Za-z0-9_.-]", "", str(api_name))[:60]
                clean_secret = str(api_secret or "")[:4000]
                if clean_name and clean_secret.strip(): named[clean_name] = clean_secret
            secret["NAMED_API_SECRETS"] = named
        elif key == "DELETE_API_SECRET":
            name = re.sub(r"[^A-Za-z0-9_.-]", "", str(value or ""))[:60]
            if name: (secret.get("NAMED_API_SECRETS") or {}).pop(name, None)
    db.execute("INSERT INTO site_settings(setting_key,setting_value_json,is_public,updated_at) VALUES('runtime_nonsecret',?,0,CURRENT_TIMESTAMP) ON CONFLICT(setting_key) DO UPDATE SET setting_value_json=excluded.setting_value_json,updated_at=CURRENT_TIMESTAMP", (json.dumps(nonsecret, ensure_ascii=False),))
    cipher = _fernet().encrypt(json.dumps(secret, ensure_ascii=False).encode()).decode()
    db.execute("INSERT INTO site_settings(setting_key,setting_value_json,is_public,updated_at) VALUES('runtime_secret_blob',?,0,CURRENT_TIMESTAMP) ON CONFLICT(setting_key) DO UPDATE SET setting_value_json=excluded.setting_value_json,updated_at=CURRENT_TIMESTAMP", (json.dumps({"ciphertext": cipher}),))
    # Apply runtime settings immediately for this running process. Secrets stay server-side.
    for key, config_key in (("SMTP_HOST", "SMTP_HOST"), ("SMTP_PORT", "SMTP_PORT"), ("SMTP_USER", "SMTP_USER"), ("SMTP_FROM", "SMTP_FROM"), ("SMTP_USE_TLS", "SMTP_USE_TLS"), ("DEV_SHOW_OTP", "DEV_SHOW_OTP"), ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_ID"), ("FACEBOOK_APP_ID", "FACEBOOK_APP_ID"), ("TRANSLATION_PROVIDER", "TRANSLATION_PROVIDER"), ("TRANSLATION_ENDPOINT", "TRANSLATION_ENDPOINT")):
        if key in nonsecret: current_app.config[config_key] = nonsecret[key]
    if "SMTP_PASSWORD" in secret: current_app.config["SMTP_PASSWORD"] = secret["SMTP_PASSWORD"]
    if "GOOGLE_CLIENT_SECRET" in secret: current_app.config["GOOGLE_CLIENT_SECRET"] = secret["GOOGLE_CLIENT_SECRET"]
    if "FACEBOOK_APP_SECRET" in secret: current_app.config["FACEBOOK_APP_SECRET"] = secret["FACEBOOK_APP_SECRET"]
    if "CUSTOM_API_SECRET" in secret: current_app.config["CUSTOM_API_SECRET"] = secret["CUSTOM_API_SECRET"]
    if "TRANSLATION_API_KEY" in secret: current_app.config["TRANSLATION_API_KEY"] = secret["TRANSLATION_API_KEY"]
    for key in ("CUSTOM_API_NAME", "CUSTOM_API_ENDPOINT", "CUSTOM_API_CONFIG"):
        if key in nonsecret: current_app.config[key] = nonsecret[key]
    # OTP policy and upload size are app configuration rather than OAuth secrets.
    app_options = {k: payload[k] for k in ("OTP_TTL_MINUTES", "OTP_MAX_ATTEMPTS", "OTP_RESEND_SECONDS", "MAX_UPLOAD_MB", "SESSION_COOKIE_SECURE", "APP_HOST", "APP_PORT", "APP_DEBUG") if k in payload}
    for key, value in app_options.items():
        try:
            if key == "MAX_UPLOAD_MB":
                current_app.config["MAX_CONTENT_LENGTH"] = max(1, min(100, int(value))) * 1024 * 1024
            elif key == "SESSION_COOKIE_SECURE":
                current_app.config[key] = bool(value)
                nonsecret[key] = bool(value)
            elif key == "APP_HOST":
                host = str(value or "127.0.0.1").strip()[:120]
                if not re.fullmatch(r"[A-Za-z0-9.:-]+", host): raise ValueError
                current_app.config["RUN_HOST"] = host
                nonsecret[key] = host
            elif key == "APP_PORT":
                port = max(1, min(65535, int(value)))
                current_app.config["RUN_PORT"] = port
                nonsecret[key] = port
            elif key == "APP_DEBUG":
                current_app.config["RUN_DEBUG"] = bool(value)
                nonsecret[key] = bool(value)
            elif key == "MAX_UPLOAD_MB":
                upload_mb = max(1, min(100, int(value)))
                current_app.config["MAX_CONTENT_LENGTH"] = upload_mb * 1024 * 1024
                nonsecret[key] = upload_mb
            else:
                number = max(1, min(60, int(value)))
                current_app.config[key] = number
                nonsecret[key] = number
        except (TypeError, ValueError):
            return False, f"{key} সঠিক নয়।"
    # Persist app-level values as well as provider settings; these must survive restart.
    db.execute("INSERT INTO site_settings(setting_key,setting_value_json,is_public,updated_at) VALUES('runtime_nonsecret',?,0,CURRENT_TIMESTAMP) ON CONFLICT(setting_key) DO UPDATE SET setting_value_json=excluded.setting_value_json,updated_at=CURRENT_TIMESTAMP", (json.dumps(nonsecret, ensure_ascii=False),))
    return True, "Runtime ও Integration Settings সংরক্ষণ হয়েছে।"



def apply_runtime_config(app):
    """Load saved Admin-managed values after schema initialization at startup."""
    with app.app_context():
        nonsecret, secret = _get_runtime()
        mapping = {
            "SMTP_HOST": "SMTP_HOST", "SMTP_PORT": "SMTP_PORT", "SMTP_USER": "SMTP_USER",
            "SMTP_FROM": "SMTP_FROM", "SMTP_USE_TLS": "SMTP_USE_TLS", "DEV_SHOW_OTP": "DEV_SHOW_OTP",
            "GOOGLE_CLIENT_ID": "GOOGLE_CLIENT_ID", "FACEBOOK_APP_ID": "FACEBOOK_APP_ID",
            "CUSTOM_API_NAME": "CUSTOM_API_NAME", "CUSTOM_API_ENDPOINT": "CUSTOM_API_ENDPOINT", "CUSTOM_API_CONFIG": "CUSTOM_API_CONFIG",
            "TRANSLATION_PROVIDER": "TRANSLATION_PROVIDER", "TRANSLATION_ENDPOINT": "TRANSLATION_ENDPOINT",
            "OTP_TTL_MINUTES": "OTP_TTL_MINUTES",
            "OTP_MAX_ATTEMPTS": "OTP_MAX_ATTEMPTS", "OTP_RESEND_SECONDS": "OTP_RESEND_SECONDS",
            "SESSION_COOKIE_SECURE": "SESSION_COOKIE_SECURE", "APP_HOST": "RUN_HOST",
            "APP_PORT": "RUN_PORT", "APP_DEBUG": "RUN_DEBUG",
        }
        for source, target in mapping.items():
            if source in nonsecret: app.config[target] = nonsecret[source]
        if "MAX_UPLOAD_MB" in nonsecret:
            app.config["MAX_CONTENT_LENGTH"] = max(1, min(100, int(nonsecret["MAX_UPLOAD_MB"]))) * 1024 * 1024
        for key in ("SMTP_PASSWORD", "GOOGLE_CLIENT_SECRET", "FACEBOOK_APP_SECRET", "CUSTOM_API_SECRET", "TRANSLATION_API_KEY"):
            if secret.get(key): app.config[key] = secret[key]


def _username_available(username, user_id=None):
    sql = "SELECT 1 FROM user_profiles WHERE username=?"
    args = [username]
    if user_id:
        sql += " AND user_id<>?"; args.append(user_id)
    return not get_db().execute(sql, args).fetchone()


def _normal_username(value):
    value = str(value or "").strip().lstrip("@").lower()
    value = "".join(ch for ch in value if ch.isalnum() or ch in "_.")[:30]
    return value


def _create_oauth_user(provider, subject, email, display_name):
    db = get_db()
    email = str(email or "").strip().lower()
    blocked = db.execute("SELECT status FROM blocked_account_emails WHERE email=? COLLATE NOCASE", (email,)).fetchone()
    if blocked and blocked["status"] == "blocked":
        raise ValueError("ACCOUNT_EMAIL_BLOCKED")
    row = db.execute("SELECT id,status FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone()
    if row:
        if row["status"] == "suspended":
            raise ValueError("ACCOUNT_SUSPENDED")
        if row["status"] == "deleted" and (not blocked or blocked["status"] != "allowed"):
            raise ValueError("ACCOUNT_EMAIL_BLOCKED")
        user_roles = [r[0] for r in db.execute("SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=?", (row["id"],)).fetchall()]
        if "admin" in user_roles and email != configured_owner_email():
            raise ValueError("OWNER_ACCOUNT_ONLY")
        user_id = row["id"]
        if row["status"] == "deleted":
            if not blocked or blocked["status"] != "allowed":
                raise ValueError("ACCOUNT_EMAIL_BLOCKED")
            db.execute("UPDATE users SET status='active',email_verified_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?", (user_id,))
            db.execute("DELETE FROM blocked_account_emails WHERE email=? COLLATE NOCASE", (email,))
        db.execute("INSERT OR IGNORE INTO user_profiles(user_id,display_name,username) VALUES(?,?,?)", (user_id, (display_name or "TOTTHO Member")[:80], _normal_username(email.split("@",1)[0]) or f"member{user_id}"))
    else:
        user_id = db.execute("INSERT INTO users(email,status,email_verified_at) VALUES(?,'active',CURRENT_TIMESTAMP)", (email,)).lastrowid
        base = _normal_username(email.split("@", 1)[0]) or "member"
        username = base; suffix = 2
        while not _username_available(username):
            username = f"{base[:24]}{suffix}"; suffix += 1
        db.execute("INSERT INTO user_profiles(user_id,display_name,username) VALUES(?,?,?)", (user_id, (display_name or "TOTTHO Member")[:80], username))
        role_id = db.execute("SELECT id FROM roles WHERE name='reader'").fetchone()[0]
        db.execute("INSERT OR IGNORE INTO user_roles(user_id,role_id) VALUES(?,?)", (user_id, role_id))
    db.execute("INSERT OR IGNORE INTO oauth_accounts(user_id,provider,provider_subject) VALUES(?,?,?)", (user_id, provider, subject))
    return user_id


def register_admin_feature_routes(app):
    @app.post("/api/v1/bootstrap/admin")
    def bootstrap_first_admin():
        try:
            import ipaddress
            if not ipaddress.ip_address(request.remote_addr or "").is_loopback:
                abort(404)
        except ValueError:
            abort(404)
        exists = get_db().execute("SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id JOIN users u ON u.id=ur.user_id WHERE r.name='admin' AND u.status='active' LIMIT 1").fetchone()
        if exists: abort(404)
        payload = _json_body()
        email = str(payload.get("email", "")).strip().lower()
        username = _normal_username(payload.get("username"))
        display_name = str(payload.get("display_name", "TOTTHO Owner")).strip()[:80]
        password = str(payload.get("password", ""))
        if not is_gmail_address(email): return _err("মূল Admin-এর জন্য একটি Gmail ঠিকানা ব্যবহার করুন (example@gmail.com)।")
        if len(username) < 3: return _err("Admin Username কমপক্ষে ৩ অক্ষরের হতে হবে।")
        if len(password) < 10 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
            return _err("Admin Password কমপক্ষে ১০ অক্ষরের এবং অক্ষর ও সংখ্যা মিশ্রিত হতে হবে।")
        if password != str(payload.get("confirm_password", "")): return _err("দুইটি Password মেলেনি।")
        db = get_db()
        if db.execute("SELECT 1 FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone(): return _err("এই Email আগে থেকেই আছে।")
        if not _username_available(username): return _err("এই Username আগে থেকেই ব্যবহৃত হচ্ছে।")
        user_id = db.execute("INSERT INTO users(email,status,email_verified_at) VALUES(?,'active',CURRENT_TIMESTAMP)", (email,)).lastrowid
        db.execute("INSERT INTO user_profiles(user_id,display_name,username) VALUES(?,?,?)", (user_id, display_name or "TOTTHO Owner", username))
        db.execute("INSERT INTO auth_credentials(user_id,password_hash) VALUES(?,?)", (user_id, generate_password_hash(password)))
        role_id = db.execute("SELECT id FROM roles WHERE name='admin'").fetchone()[0]
        db.execute("INSERT INTO user_roles(user_id,role_id) VALUES(?,?)", (user_id, role_id))
        db.execute("INSERT INTO site_settings(setting_key,setting_value_json,is_public,updated_by) VALUES('admin_owner_email',?,0,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value_json=excluded.setting_value_json,updated_by=excluded.updated_by,updated_at=CURRENT_TIMESTAMP", (json.dumps(email), user_id))
        db.execute("INSERT INTO audit_logs(actor_id,action,resource_type,resource_id,metadata_json) VALUES(?,?,?,?,?)", (user_id, "bootstrap.admin.created", "admin", str(user_id), "{}"))
        login_user(user_id)
        return _ok({"next": current_app.config["ADMIN_BASE_PATH"]}, "Admin তৈরি হয়েছে এবং Dashboard চালু হয়েছে।", 201)

    @app.get("/api/v1/admin/runtime-config")
    @role_required("admin")
    def admin_runtime_get():
        return _ok(runtime_public_config())

    @app.put("/api/v1/admin/runtime-config")
    @role_required("admin")
    def admin_runtime_put():
        payload = _json_body()
        ok, message = _save_runtime(payload)
        if not ok: return _err(message)
        # Runtime app controls also saved encrypted/nonsecret; store options for next boot.
        nonsecret, secret = _get_runtime()
        for key in ("OTP_TTL_MINUTES", "OTP_MAX_ATTEMPTS", "OTP_RESEND_SECONDS", "MAX_UPLOAD_MB", "SESSION_COOKIE_SECURE"):
            if key in payload: nonsecret[key] = payload[key]
        get_db().execute("INSERT INTO site_settings(setting_key,setting_value_json,is_public,updated_at) VALUES('runtime_nonsecret',?,0,CURRENT_TIMESTAMP) ON CONFLICT(setting_key) DO UPDATE SET setting_value_json=excluded.setting_value_json,updated_at=CURRENT_TIMESTAMP", (json.dumps(nonsecret, ensure_ascii=False),))
        return _ok(runtime_public_config(), message)

    @app.post("/api/v1/admin/security/rotate-secret")
    @role_required("admin")
    def admin_rotate_secret():
        # The Flask signing key is normally generated in instance/secret.key.
        # Do not silently override an explicit deployment environment variable.
        if os.getenv("TOTTHO_SECRET_KEY"):
            return _err("TOTTHO_SECRET_KEY environment variable সেট করা আছে। Hosting/Environment থেকে সেটি পরিবর্তন করতে হবে।", 409)
        try:
            from cryptography.fernet import Fernet
            old_nonsecret, old_secret = _get_runtime()
            new_key = secrets.token_urlsafe(64)
            new_fernet_key = base64.urlsafe_b64encode(hashlib.sha256(new_key.encode("utf-8")).digest())
            new_cipher = Fernet(new_fernet_key).encrypt(json.dumps(old_secret, ensure_ascii=False).encode()).decode()
            db = get_db()
            db.execute(
                "INSERT INTO site_settings(setting_key,setting_value_json,is_public,updated_at) VALUES('runtime_secret_blob',?,0,CURRENT_TIMESTAMP) "
                "ON CONFLICT(setting_key) DO UPDATE SET setting_value_json=excluded.setting_value_json,updated_at=CURRENT_TIMESTAMP",
                (json.dumps({"ciphertext": new_cipher}),)
            )
            from pathlib import Path
            key_file = Path(current_app.instance_path) / "secret.key"
            key_file.write_text(new_key, encoding="utf-8")
            try: key_file.chmod(0o600)
            except OSError: pass
            current_app.config["SECRET_KEY"] = new_key
            return _ok({"restart_required": True}, "অ্যাপের Internal Secret Key নিরাপদে Rotate হয়েছে। Browser session পুনরায় যাচাই করতে লগইন লাগতে পারে; Server Restart করুন।")
        except Exception:
            current_app.logger.exception("Admin secret rotation failed")
            return _err("Internal Secret Key পরিবর্তন করা যায়নি। Server log পরীক্ষা করুন।", 500)

    @app.patch("/api/v1/admin/account")
    @role_required("admin")
    def admin_account_update():
        actor=current_user(); db=get_db(); payload=_json_body(); user_id=actor["id"]
        updates={}
        display_name=str(payload.get("display_name",actor.get("display_name") or "")).strip()[:80]
        if not display_name: return _err("Admin নাম খালি রাখা যাবে না।")
        username=_normal_username(payload.get("username",actor.get("username")))
        if len(username)<3 or not _username_available(username,user_id): return _err("Username সঠিক নয় বা আগে থেকে ব্যবহৃত।")
        email=str(payload.get("email",actor.get("email"))).strip().lower()
        if not re_full_email(email): return _err("সঠিক ইমেইল লিখুন।")
        if email != actor.get("email", "").lower():
            return _err("মূল Admin Gmail পরিবর্তন করতে Admin Security পেজের OTP Verification ব্যবহার করুন।", 403)
        clash=db.execute("SELECT id FROM users WHERE email=? COLLATE NOCASE AND id<>?",(email,user_id)).fetchone()
        if clash:return _err("এই ইমেইল অন্য অ্যাকাউন্টে ব্যবহৃত হচ্ছে।")
        db.execute("UPDATE user_profiles SET display_name=?,username=?,bio=?,updated_at=CURRENT_TIMESTAMP WHERE user_id=?",(display_name,username,str(payload.get("bio",actor.get("bio") or ""))[:1000],user_id))
        db.execute("UPDATE users SET email=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",(email,user_id))
        for field in ("avatar_media_id","cover_media_id"):
            if field in payload:
                value=payload[field]
                if value in (None,""): media_id=None
                else:
                    try: media_id=int(value)
                    except (TypeError,ValueError): return _err("Media ID সঠিক নয়।")
                    media=db.execute("SELECT id FROM media_assets WHERE id=? AND (owner_id=? OR owner_id IS NULL)",(media_id,user_id)).fetchone()
                    if not media:return _err("ছবিটি আপনার Gallery-তে পাওয়া যায়নি।")
                db.execute(f"UPDATE user_profiles SET {field}=? WHERE user_id=?",(media_id,user_id))
        password=str(payload.get("new_password") or "")
        if password:
            current_password=str(payload.get("current_password") or "")
            credential=db.execute("SELECT password_hash FROM auth_credentials WHERE user_id=?",(user_id,)).fetchone()
            if not credential or not check_password_hash(credential["password_hash"],current_password):return _err("Password বদলাতে বর্তমান Admin Password সঠিকভাবে দিতে হবে।",401)
            if len(password)<10 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):return _err("নতুন Password কমপক্ষে ১০ অক্ষরের এবং অক্ষর-সংখ্যা মেশানো হতে হবে।")
            db.execute("UPDATE auth_credentials SET password_hash=?,password_updated_at=CURRENT_TIMESTAMP WHERE user_id=?",(generate_password_hash(password),user_id))
            db.execute("UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=? AND revoked_at IS NULL",(user_id,))
            return _ok({"reauth":True},"Admin তথ্য ও Password আপডেট হয়েছে। আবার লগইন করুন।")
        return _ok(message="Admin Account আপডেট হয়েছে।")

    @app.post("/api/v1/admin/security/regenerate-url")
    @role_required("admin")
    def admin_regenerate_url():
        return _err("Admin URL স্থায়ীভাবে নির্ধারিত। নিরাপত্তার কারণে এটি কোনো আপডেট বা Admin Action-এ পরিবর্তন করা হবে না।", 409)

    @app.patch("/api/v1/admin/users/<int:user_id>/full")
    @role_required("admin")
    def admin_user_full_update(user_id):
        payload = _json_body(); db = get_db(); actor = current_user()
        target = db.execute("SELECT u.id,u.status,u.email,EXISTS(SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=u.id AND r.name='admin') AS is_admin FROM users u WHERE u.id=?", (user_id,)).fetchone()
        if not target: return _err("ব্যবহারকারী পাওয়া যায়নি।", 404)
        if target["is_admin"]: return _err("মূল Admin-এর Email, Username ও Password শুধু Admin Security পেজ থেকে পরিবর্তন করা যাবে।", 403)
        role_name = payload.get("role")
        if role_name and role_name not in {"reader", "creator", "moderator", "admin"}: return _err("Role সঠিক নয়।")
        if role_name == "admin" and user_id != actor["id"]: return _err("শুধু একক অনুমোদিত Owner-ই Admin Role রাখতে পারবেন।", 403)
        if actor and actor["id"] == user_id and (payload.get("status") in {"suspended", "deleted"} or role_name not in (None, "admin")):
            return _err("নিজের Admin Account-এর ক্ষমতা বা অবস্থা এভাবে পরিবর্তন করা যাবে না।", 400)
        profile = db.execute("SELECT * FROM user_profiles WHERE user_id=?", (user_id,)).fetchone()
        updates = {}
        for key, col, limit in (("display_name", "display_name", 80), ("bio", "bio", 1000)):
            if key in payload: updates[col] = str(payload[key] or "")[:limit]
        if "username" in payload:
            username = _normal_username(payload["username"])
            if len(username) < 3 or not _username_available(username, user_id): return _err("Username ভুল বা আগে থেকে ব্যবহৃত।")
            updates["username"] = username
        for media_field in ("avatar_media_id", "cover_media_id"):
            if media_field in payload:
                raw_media = payload.get(media_field)
                if raw_media in (None, ""):
                    updates[media_field] = None
                else:
                    try: media_id = int(raw_media)
                    except (TypeError, ValueError): return _err("Profile image Media ID সঠিক নয়।")
                    if not db.execute("SELECT id FROM media_assets WHERE id=?", (media_id,)).fetchone(): return _err("নির্বাচিত ছবি Gallery-তে নেই।")
                    updates[media_field] = media_id
        if updates:
            sets = ",".join(f"{key}=?" for key in updates)
            db.execute(f"UPDATE user_profiles SET {sets},updated_at=CURRENT_TIMESTAMP WHERE user_id=?", (*updates.values(), user_id))
        if "email" in payload and str(payload.get("email", "")).strip().lower() != target["email"].lower():
            return _err("Email পরিবর্তন করতে Admin Security পেজের Owner Email Verification ব্যবহার করুন।", 400)
        if payload.get("status") in {"active", "suspended", "deleted"}:
            if target["is_admin"] and payload["status"] != "active": return _err("মূল Admin Account suspend/delete করা যাবে না।", 403)
            db.execute("UPDATE users SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?", (payload["status"],user_id))
            if payload["status"] != "active": db.execute("UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=? AND revoked_at IS NULL",(user_id,))
            if payload["status"] == "deleted":
                db.execute("INSERT INTO blocked_account_emails(email,status,reason,deleted_by,deleted_at,updated_by,updated_at) VALUES(?,'blocked','Account deleted by Admin',?,CURRENT_TIMESTAMP,?,CURRENT_TIMESTAMP) ON CONFLICT(email) DO UPDATE SET status='blocked',reason='Account deleted by Admin',deleted_by=excluded.deleted_by,deleted_at=CURRENT_TIMESTAMP,updated_by=excluded.updated_by,updated_at=CURRENT_TIMESTAMP", (target["email"], actor["id"], actor["id"]))
        if role_name:
            role_id=db.execute("SELECT id FROM roles WHERE name=?",(role_name,)).fetchone()[0]
            db.execute("DELETE FROM user_roles WHERE user_id=?",(user_id,))
            db.execute("INSERT INTO user_roles(user_id,role_id) VALUES(?,?)",(user_id,role_id))
        if payload.get("new_password"):
            pw=str(payload["new_password"])
            if len(pw)<10 or not any(c.isalpha() for c in pw) or not any(c.isdigit() for c in pw): return _err("নতুন Password কমপক্ষে ১০ অক্ষর, অক্ষর ও সংখ্যা হতে হবে।")
            db.execute("INSERT INTO auth_credentials(user_id,password_hash,password_updated_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET password_hash=excluded.password_hash,password_updated_at=CURRENT_TIMESTAMP",(user_id,generate_password_hash(pw)))
            db.execute("UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=? AND revoked_at IS NULL",(user_id,))
        db.execute("INSERT INTO audit_logs(actor_id,action,resource_type,resource_id,metadata_json) VALUES(?,?,?,?,?)",(actor["id"] if actor else None,"admin.user.updated","user",str(user_id),json.dumps({"fields":list(payload)},ensure_ascii=False)))
        return _ok(message="ব্যবহারকারীর সব পরিবর্তন সংরক্ষণ হয়েছে।")

    @app.post("/api/v1/admin/articles/full")
    @role_required("admin")
    def admin_article_full_create():
        payload = _json_body()
        db = get_db()
        actor = current_user()
        title = str(payload.get("title", "")).strip()[:180]
        if not title:
            return _err("আর্টিকেলের শিরোনাম প্রয়োজন।")
        excerpt = str(payload.get("excerpt", "")).strip()[:500]
        from .content_utils import sanitize_rich_html, slugify
        body_html = sanitize_rich_html(str(payload.get("body_html", "")))
        status = str(payload.get("status") or ("published" if payload.get("publish") else "draft"))
        if status not in {"draft", "pending", "published"}:
            return _err("Status সঠিক নয়।")
        category_id = payload.get("category_id")
        if category_id not in (None, ""):
            try:
                category_id = int(category_id)
            except (TypeError, ValueError):
                return _err("ক্যাটাগরি সঠিক নয়।")
            if not db.execute("SELECT id FROM categories WHERE id=? AND is_active=1", (category_id,)).fetchone():
                return _err("নির্বাচিত ক্যাটাগরি পাওয়া যায়নি।")
        cover_media_id = payload.get("cover_media_id")
        if cover_media_id not in (None, ""):
            try:
                cover_media_id = int(cover_media_id)
            except (TypeError, ValueError):
                return _err("কভার ছবি সঠিক নয়।")
            if not db.execute("SELECT id FROM media_assets WHERE id=? AND (owner_id=? OR owner_id IS NULL)", (cover_media_id, actor["id"])).fetchone():
                return _err("এই কভার ছবিটি ব্যবহারের অনুমতি নেই।", 403)
        base_slug = slugify(title) or "article"
        slug = base_slug
        suffix = 2
        while db.execute("SELECT 1 FROM articles WHERE slug=?", (slug,)).fetchone():
            slug = f"{base_slug}-{suffix}"
            suffix += 1
        article_id = db.execute(
            "INSERT INTO articles(author_id,title,slug,excerpt,status,published_at) VALUES(?,?,?,?,?,CASE WHEN ?='published' THEN CURRENT_TIMESTAMP ELSE NULL END)",
            (actor["id"], title, slug, excerpt, status, status),
        ).lastrowid
        db.execute("INSERT INTO article_blocks(article_id,position,block_type,payload_json) VALUES(?,0,'rich_html',?)", (article_id, json.dumps({"html": body_html}, ensure_ascii=False)))
        if category_id:
            db.execute("INSERT INTO article_categories(article_id,category_id,is_primary) VALUES(?,?,1)", (article_id, category_id))
        if cover_media_id:
            db.execute("INSERT INTO content_media(media_id,entity_type,entity_id,usage_role) VALUES(?,'article',?,'cover')", (cover_media_id, article_id))
        db.execute("INSERT INTO audit_logs(actor_id,action,resource_type,resource_id,metadata_json) VALUES(?,?,?,?,?)", (actor["id"], "admin.article.created", "article", str(article_id), json.dumps({"status": status}, ensure_ascii=False)))
        return _ok({"id": article_id, "slug": slug, "url": url_for("page_8", slug=slug)}, "আর্টিকেল সংরক্ষণ হয়েছে।", 201)

    @app.patch("/api/v1/admin/articles/<int:article_id>/full")
    @role_required("admin")
    def admin_article_full_update(article_id):
        payload=_json_body(); db=get_db(); row=db.execute("SELECT * FROM articles WHERE id=?",(article_id,)).fetchone()
        if not row:return _err("আর্টিকেল পাওয়া যায়নি।",404)
        title=str(payload.get("title",row["title"])).strip()[:180]
        if not title:return _err("শিরোনাম খালি রাখা যাবে না।")
        excerpt=str(payload.get("excerpt",row["excerpt"]))[:500]
        slug=row["slug"]
        status=payload.get("status",row["status"])
        if status not in {"draft","pending","published","archived","rejected"}:return _err("Status সঠিক নয়।")
        from .content_utils import sanitize_rich_html, slugify
        if title != row["title"]:
            base=slugify(title); slug=base; n=2
            while db.execute("SELECT 1 FROM articles WHERE slug=? AND id<>?",(slug,article_id)).fetchone():slug=f"{base}-{n}";n+=1
        html=sanitize_rich_html(str(payload.get("body_html", "")))
        db.execute("UPDATE articles SET title=?,slug=?,excerpt=?,status=?,published_at=CASE WHEN ?='published' THEN COALESCE(published_at,CURRENT_TIMESTAMP) ELSE published_at END,updated_at=CURRENT_TIMESTAMP WHERE id=?",(title,slug,excerpt,status,status,article_id))
        db.execute("DELETE FROM article_blocks WHERE article_id=?",(article_id,))
        db.execute("INSERT INTO article_blocks(article_id,position,block_type,payload_json) VALUES(?,0,'rich_html',?)",(article_id,json.dumps({"html":html},ensure_ascii=False)))
        if "category_id" in payload:
            db.execute("DELETE FROM article_categories WHERE article_id=?",(article_id,))
            if payload.get("category_id"):
                cat=db.execute("SELECT id FROM categories WHERE id=?",(int(payload["category_id"]),)).fetchone()
                if not cat:return _err("ক্যাটাগরি পাওয়া যায়নি।")
                db.execute("INSERT INTO article_categories(article_id,category_id,is_primary) VALUES(?,?,1)",(article_id,cat["id"]))
        db.execute("INSERT INTO audit_logs(action,resource_type,resource_id,metadata_json) VALUES('admin.article.updated','article',?,?)",(str(article_id),json.dumps({"status":status},ensure_ascii=False)))
        return _ok({"url":url_for("page_8",slug=slug)},"আর্টিকেল আপডেট হয়েছে।")

    @app.post("/api/v1/admin/videos")
    @role_required("admin")
    def admin_video_create():
        payload = _json_body()
        actor = current_user()
        title = str(payload.get("title", "")).strip()[:180]
        source_url = str(payload.get("source_url", "")).strip()[:1000]
        description = str(payload.get("description", "")).strip()[:3000]
        parsed = urllib.parse.urlparse(source_url)
        host = (parsed.hostname or "").lower()
        allowed_hosts = {"youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be", "vimeo.com", "www.vimeo.com", "player.vimeo.com"}
        if not title or parsed.scheme not in {"http", "https"} or host not in allowed_hosts:
            return _err("শিরোনাম এবং সঠিক YouTube/Vimeo URL দিন।")
        status = "published" if payload.get("publish") else "draft"
        from .content_utils import slugify
        base_slug = slugify(title) or "video"
        slug = base_slug
        suffix = 2
        db = get_db()
        while db.execute("SELECT 1 FROM videos WHERE slug=?", (slug,)).fetchone():
            slug = f"{base_slug}-{suffix}"
            suffix += 1
        video_id = db.execute(
            "INSERT INTO videos(author_id,title,slug,description,source_url,status,published_at) VALUES(?,?,?,?,?,?,CASE WHEN ?='published' THEN CURRENT_TIMESTAMP ELSE NULL END)",
            (actor["id"], title, slug, description, source_url, status, status),
        ).lastrowid
        db.execute("INSERT INTO audit_logs(actor_id,action,resource_type,resource_id,metadata_json) VALUES(?,?,?,?,?)", (actor["id"], "admin.video.created", "video", str(video_id), json.dumps({"status": status}, ensure_ascii=False)))
        return _ok({"id": video_id, "slug": slug, "url": url_for("page_9", slug=slug)}, "ভিডিও লিংক সংরক্ষণ হয়েছে।", 201)

    @app.patch("/api/v1/admin/videos/<int:video_id>")
    @role_required("admin")
    def admin_video_update(video_id):
        payload=_json_body(); db=get_db(); row=db.execute("SELECT * FROM videos WHERE id=?",(video_id,)).fetchone()
        if not row:return _err("ভিডিও পাওয়া যায়নি।",404)
        title=str(payload.get("title",row["title"])).strip()[:180]
        url=str(payload.get("source_url",row["source_url"])).strip()[:1000]
        status=payload.get("status",row["status"])
        if not title or not url.startswith(("https://","http://")):return _err("শিরোনাম ও সঠিক Video URL দিন।")
        if status not in {"draft","pending","published","archived","rejected"}:return _err("Status সঠিক নয়।")
        db.execute("UPDATE videos SET title=?,description=?,source_url=?,status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",(title,str(payload.get("description",row["description"]))[:3000],url,status,video_id))
        return _ok(message="ভিডিও আপডেট হয়েছে।")

    @app.delete("/api/v1/admin/categories/<int:category_id>/permanent")
    @role_required("admin")
    def admin_category_permanent_delete(category_id):
        db=get_db(); row=db.execute("SELECT id FROM categories WHERE id=?",(category_id,)).fetchone()
        if not row:return _err("ক্যাটাগরি পাওয়া যায়নি।",404)
        db.execute("DELETE FROM article_categories WHERE category_id=?",(category_id,))
        db.execute("DELETE FROM categories WHERE id=?",(category_id,))
        return _ok(message="ক্যাটাগরি স্থায়ীভাবে মুছে ফেলা হয়েছে।")

    @app.delete("/api/v1/admin/media/<int:media_id>")
    @role_required("admin")
    def admin_media_delete(media_id):
        db=get_db(); row=db.execute("SELECT storage_key FROM media_assets WHERE id=?",(media_id,)).fetchone()
        if not row:return _err("মিডিয়া পাওয়া যায়নি।",404)
        storage_key = row["storage_key"]
        # First detach every known reference so the asset can be removed safely.
        db.execute("DELETE FROM content_media WHERE media_id=?",(media_id,))
        db.execute("UPDATE user_profiles SET avatar_media_id=NULL WHERE avatar_media_id=?",(media_id,))
        db.execute("UPDATE user_profiles SET cover_media_id=NULL WHERE cover_media_id=?",(media_id,))
        for setting_key in ("site_logo_media_id", "site_banner_media_id"):
            setting = db.execute("SELECT setting_value_json FROM site_settings WHERE setting_key=?", (setting_key,)).fetchone()
            if setting:
                try: current_value = json.loads(setting["setting_value_json"])
                except (TypeError, json.JSONDecodeError): current_value = None
                if str(current_value) == str(media_id):
                    db.execute("UPDATE site_settings SET setting_value_json='null',updated_at=CURRENT_TIMESTAMP WHERE setting_key=?", (setting_key,))
        # Remove image references embedded in rich article blocks as well.
        block_rows = db.execute("SELECT id,payload_json FROM article_blocks WHERE payload_json LIKE ?", (f"%{storage_key}%",)).fetchall()
        for block in block_rows:
            try: payload = json.loads(block["payload_json"] or "{}")
            except (TypeError, json.JSONDecodeError): continue
            changed = False
            for key in ("url", "src"):
                if storage_key in str(payload.get(key, "")):
                    payload[key] = ""
                    changed = True
            if isinstance(payload.get("html"), str) and storage_key in payload["html"]:
                payload["html"] = re.sub(r"<img\b(?=[^>]*" + re.escape(storage_key) + r")[^>]*>", "", payload["html"], flags=re.I)
                changed = True
            if changed:
                db.execute("UPDATE article_blocks SET payload_json=? WHERE id=?", (json.dumps(payload, ensure_ascii=False), block["id"]))
        db.execute("DELETE FROM media_assets WHERE id=?",(media_id,))
        from pathlib import Path
        upload_root = Path(current_app.config["UPLOAD_FOLDER"]).resolve()
        target = (upload_root / storage_key).resolve()
        try:
            if target.is_relative_to(upload_root): target.unlink(missing_ok=True)
        except OSError: current_app.logger.exception("Could not delete media file")
        actor=current_user()
        db.execute("INSERT INTO audit_logs(actor_id,action,resource_type,resource_id,metadata_json) VALUES(?,?,?,?,?)", (actor["id"] if actor else None,"media.deleted","media",str(media_id),json.dumps({"storage_key":storage_key},ensure_ascii=False)))
        return _ok(message="মিডিয়া এবং এর সংযুক্ত রেফারেন্স মুছে ফেলা হয়েছে।")

    @app.delete("/api/v1/admin/comments/<int:comment_id>")
    @role_required("admin", "moderator")
    def admin_comment_delete(comment_id):
        cur=get_db().execute("DELETE FROM comments WHERE id=?",(comment_id,))
        if not cur.rowcount:return _err("কমেন্ট পাওয়া যায়নি।",404)
        return _ok(message="কমেন্ট স্থায়ীভাবে মুছে ফেলা হয়েছে।")

    @app.patch("/api/v1/admin/tags/<int:tag_id>")
    @role_required("admin")
    def admin_tag_update(tag_id):
        name=str(_json_body().get("name", "")).strip()[:80]
        if not name:return _err("Tag নাম লিখুন।")
        cur=get_db().execute("UPDATE tags SET name=? WHERE id=?",(name,tag_id))
        if not cur.rowcount:return _err("Tag পাওয়া যায়নি।",404)
        return _ok(message="Tag আপডেট হয়েছে।")

    @app.delete("/api/v1/admin/tags/<int:tag_id>")
    @role_required("admin")
    def admin_tag_delete(tag_id):
        db=get_db(); db.execute("DELETE FROM article_tags WHERE tag_id=?",(tag_id,)); cur=db.execute("DELETE FROM tags WHERE id=?",(tag_id,))
        if not cur.rowcount:return _err("Tag পাওয়া যায়নি।",404)
        return _ok(message="Tag মুছে ফেলা হয়েছে।")

    @app.put("/api/v1/admin/static-pages/<int:page_id>")
    @role_required("admin")
    def admin_static_page_update(page_id):
        payload = _json_body(); db = get_db()
        row = db.execute("SELECT id,slug FROM static_pages WHERE id=?", (page_id,)).fetchone()
        if not row: return _err("Static Page পাওয়া যায়নি।", 404)
        title = str(payload.get("title", "")).strip()[:140]
        body = str(payload.get("body", "")).strip()[:50000]
        status = str(payload.get("status", "published"))
        if not title: return _err("Page title খালি রাখা যাবে না।")
        if status not in {"draft", "published"}: return _err("Page status সঠিক নয়।")
        blocks = [{"type": "paragraph", "text": paragraph.strip()} for paragraph in body.splitlines() if paragraph.strip()]
        db.execute("UPDATE static_pages SET title=?,body_blocks_json=?,status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?", (title, json.dumps(blocks, ensure_ascii=False), status, page_id))
        actor = current_user()
        db.execute("INSERT INTO audit_logs(actor_id,action,resource_type,resource_id,metadata_json) VALUES(?,?,?,?,?)", (actor["id"] if actor else None, "admin.static_page.updated", "static_page", str(page_id), json.dumps({"slug": row["slug"], "status": status}, ensure_ascii=False)))
        return _ok(message="Static Page আপডেট হয়েছে।")

    @app.put("/api/v1/admin/footer/extended")
    @role_required("admin")
    def footer_extended_put():
        payload=_json_body(); socials=[]
        from .routes import normalise_social_url, social_platform
        for row in payload.get("social_links",[])[:20]:
            url=normalise_social_url(row.get("url", ""))
            if not url: continue
            platform=social_platform(url)
            label=str(row.get("label", "")).strip()[:60] or platform.title()
            socials.append({"label":label,"url":url,"platform":platform})
        copyright=str(payload.get("copyright_text", ""))[:240]
        actor=current_user()
        for key,value in (("footer_social_links",socials),("copyright_text",copyright)):
            get_db().execute("INSERT INTO site_settings(setting_key,setting_value_json,is_public,updated_by,updated_at) VALUES(?,?,1,?,CURRENT_TIMESTAMP) ON CONFLICT(setting_key) DO UPDATE SET setting_value_json=excluded.setting_value_json,is_public=1,updated_by=excluded.updated_by,updated_at=CURRENT_TIMESTAMP",(key,json.dumps(value,ensure_ascii=False),actor["id"] if actor else None))
        return _ok(message="Social links ও Copyright প্রকাশিত হয়েছে।")

    @app.get("/api/v1/creator/analytics")
    def creator_analytics():
        user=current_user()
        if not user:return _err("লগইন করতে হবে।",401)
        roles=set(user.get("roles",[]))
        if not roles.intersection({"creator","admin"}):return _err("Creator permission প্রয়োজন।",403)
        range_key=request.args.get("range","7d")
        hours={"1h":1,"24h":24,"7d":168,"30d":720,"90d":2160,"365d":8760}.get(range_key,168)
        kind=request.args.get("type","all")
        types=["article_view","video_view"] if kind=="all" else (["article_view"] if kind=="article" else ["video_view"])
        start=(datetime.utcnow()-timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        marks=",".join("?" for _ in types)
        # Count every valid view event (anonymous and signed-in) belonging to this creator's content.
        # Use content_type-specific ownership checks to avoid collisions between article/video IDs.
        if hours <= 1:
            # Five-minute buckets make the last-hour view useful rather than a single bar.
            bucket_expr = "datetime((CAST(strftime('%s', occurred_at) AS INTEGER) / 300) * 300, 'unixepoch')"
        elif hours <= 24:
            bucket_expr = "strftime('%Y-%m-%d %H:00:00', occurred_at)"
        elif hours <= 720:
            bucket_expr = "strftime('%Y-%m-%d', occurred_at)"
        else:
            bucket_expr = "strftime('%Y-W%W', occurred_at)"
        rows=get_db().execute(
            f"SELECT {bucket_expr} AS bucket, COUNT(*) AS total FROM analytics_events "
            f"WHERE event_type IN ({marks}) AND occurred_at>=? AND "
            "((content_type='article' AND content_id IN (SELECT id FROM articles WHERE author_id=?)) "
            "OR (content_type='video' AND content_id IN (SELECT id FROM videos WHERE author_id=?))) "
            "GROUP BY bucket ORDER BY bucket",
            (*types,start,user["id"],user["id"])
        ).fetchall()
        points=[{"label":r["bucket"],"value":r["total"]} for r in rows]
        event_total=sum(int(point["value"]) for point in points)
        return _ok({"range":range_key,"type":kind,"total":event_total,"points":points,"articles":get_db().execute("SELECT COUNT(*) FROM articles WHERE author_id=?",(user["id"],)).fetchone()[0],"videos":get_db().execute("SELECT COUNT(*) FROM videos WHERE author_id=?",(user["id"],)).fetchone()[0]})

    # --- Single owner email: verified change, strict Admin login identity ---
    @app.post("/api/v1/admin/security/owner-email/start")
    @role_required("admin")
    def admin_owner_email_change_start():
        actor = current_user(); payload = _json_body(); db = get_db()
        email = str(payload.get("email", "")).strip().lower()
        current_password = str(payload.get("current_password", ""))
        if not is_gmail_address(email): return _err("মূল Admin-এর জন্য @gmail.com ঠিকানা ব্যবহার করুন।")
        credential = db.execute("SELECT password_hash FROM auth_credentials WHERE user_id=?", (actor["id"],)).fetchone()
        if not credential or not check_password_hash(credential["password_hash"], current_password):
            return _err("বর্তমান Admin Password সঠিক নয়।", 401)
        clash = db.execute("SELECT id FROM users WHERE email=? COLLATE NOCASE AND id<>?", (email, actor["id"])).fetchone()
        if clash: return _err("এই Gmail অন্য অ্যাকাউন্টে ব্যবহার হচ্ছে।")
        if email == actor["email"].lower(): return _ok({"same": True}, "এই Gmail-ই বর্তমানে Owner Email হিসেবে ব্যবহৃত হচ্ছে।")
        try:
            from .routes import _issue_otp
            otp_result = _issue_otp(email, "change_email", actor["id"])
        except ValueError as exc:
            return _err(str(exc), 429)
        except RuntimeError as exc:
            return _err(str(exc), 503)
        session["pending_owner_email_change"] = {"email": email, "user_id": actor["id"]}
        return _ok({"email": email, "email_sent": otp_result.get("email_sent", False), "dev_otp": otp_result.get("dev_otp", "")}, "নতুন Gmail-এ OTP পাঠানো হয়েছে। OTP দিয়ে নিশ্চিত করুন।")

    @app.post("/api/v1/admin/security/owner-email/confirm")
    @role_required("admin")
    def admin_owner_email_change_confirm():
        actor = current_user(); payload = _json_body(); db = get_db()
        pending = session.get("pending_owner_email_change") or {}
        email = str(pending.get("email", "")).strip().lower()
        otp = str(payload.get("otp", "")).strip()
        if not email or pending.get("user_id") != actor["id"]: return _err("Owner Email change request পাওয়া যায়নি। আবার OTP পাঠান।", 400)
        row = db.execute("SELECT * FROM email_otps WHERE email=? AND user_id=? AND purpose='change_email' AND consumed_at IS NULL ORDER BY id DESC LIMIT 1", (email, actor["id"])).fetchone()
        if not row or row["attempts"] >= current_app.config["OTP_MAX_ATTEMPTS"]: return _err("OTP পাওয়া যায়নি অথবা চেষ্টা করার সীমা শেষ।", 400)
        db.execute("UPDATE email_otps SET attempts=attempts+1 WHERE id=?", (row["id"],))
        from .security import hash_otp
        if row["expires_at"] <= datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S") or not secrets.compare_digest(row["otp_hash"], hash_otp(email, "change_email", otp)):
            return _err("OTP সঠিক নয় অথবা মেয়াদ শেষ।", 400)
        clash = db.execute("SELECT id FROM users WHERE email=? COLLATE NOCASE AND id<>?", (email, actor["id"])).fetchone()
        if clash: return _err("এই Gmail অন্য অ্যাকাউন্টে ব্যবহার হচ্ছে।")
        db.execute("UPDATE users SET email=?,email_verified_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?", (email, actor["id"]))
        db.execute("INSERT INTO site_settings(setting_key,setting_value_json,is_public,updated_at) VALUES('admin_owner_email',?,0,CURRENT_TIMESTAMP) ON CONFLICT(setting_key) DO UPDATE SET setting_value_json=excluded.setting_value_json,updated_at=CURRENT_TIMESTAMP", (json.dumps(email),))
        db.execute("UPDATE email_otps SET consumed_at=CURRENT_TIMESTAMP WHERE id=?", (row["id"],))
        current_session_ref = session.get("session_ref")
        if current_session_ref:
            db.execute("UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=? AND session_hash<>? AND revoked_at IS NULL", (actor["id"], current_session_ref))
        session.pop("pending_owner_email_change", None)
        return _ok({"email": email}, "নতুন Gmail এখন একমাত্র মূল Admin Email হিসেবে সংরক্ষিত হয়েছে। অন্য Admin session বাতিল করা হয়েছে।")

    # --- Owner username/display-name update from Admin Security ---
    @app.post("/api/v1/admin/security/profile")
    @role_required("admin")
    def admin_security_profile_update():
        actor = current_user(); payload = _json_body(); db = get_db()
        current_password = str(payload.get("current_password", ""))
        credential = db.execute("SELECT password_hash FROM auth_credentials WHERE user_id=?", (actor["id"],)).fetchone()
        if not credential or not check_password_hash(credential["password_hash"], current_password):
            return _err("পরিচয় পরিবর্তনের জন্য বর্তমান Admin Password সঠিক হতে হবে।", 401)
        display_name = str(payload.get("display_name", "")).strip()[:80]
        username = _normal_username(payload.get("username"))
        if not display_name: return _err("Admin নাম খালি রাখা যাবে না।")
        if len(username) < 3: return _err("Admin Username কমপক্ষে ৩ অক্ষরের হতে হবে।")
        if not _username_available(username, actor["id"]): return _err("এই Username আগে থেকেই ব্যবহৃত হচ্ছে।")
        db.execute("UPDATE user_profiles SET display_name=?,username=?,updated_at=CURRENT_TIMESTAMP WHERE user_id=?", (display_name, username, actor["id"]))
        db.execute("INSERT INTO audit_logs(actor_id,action,resource_type,resource_id,metadata_json) VALUES(?,?,?,?,?)", (actor["id"], "admin.identity.updated", "user", str(actor["id"]), json.dumps({"username": username}, ensure_ascii=False)))
        return _ok({"username": username}, "মূল Admin-এর নাম ও Username আপডেট হয়েছে।")

    # --- Owner password change from the Admin Security page ---
    @app.post("/api/v1/admin/security/password")
    @role_required("admin")
    def admin_security_password_change():
        actor = current_user(); payload = _json_body(); db = get_db()
        current_password = str(payload.get("current_password", ""))
        new_password = str(payload.get("new_password", ""))
        confirm_password = str(payload.get("confirm_password", ""))
        credential = db.execute("SELECT password_hash FROM auth_credentials WHERE user_id=?", (actor["id"],)).fetchone()
        if not credential or not check_password_hash(credential["password_hash"], current_password):
            return _err("বর্তমান Admin Password সঠিক নয়।", 401)
        if len(new_password) < 10 or not any(c.isalpha() for c in new_password) or not any(c.isdigit() for c in new_password):
            return _err("নতুন Password কমপক্ষে ১০ অক্ষরের এবং অক্ষর-সংখ্যা মেশানো হতে হবে।")
        if new_password != confirm_password:
            return _err("নতুন Password ও Confirm Password মিলছে না।")
        if check_password_hash(credential["password_hash"], new_password):
            return _err("নতুন Password আগের Password-এর মতো হতে পারবে না।")
        db.execute("UPDATE auth_credentials SET password_hash=?,password_updated_at=CURRENT_TIMESTAMP WHERE user_id=?", (generate_password_hash(new_password), actor["id"]))
        current_session = session.get("session_ref", "")
        db.execute("UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=? AND session_hash<>? AND revoked_at IS NULL", (actor["id"], current_session))
        db.execute("INSERT INTO audit_logs(actor_id,action,resource_type,resource_id,metadata_json) VALUES(?,?,?,?,?)", (actor["id"], "admin.password.changed", "user", str(actor["id"]), json.dumps({"sessions_revoked": "all_except_current"})))
        return _ok(message="Admin Password পরিবর্তন হয়েছে। অন্য সব ডিভাইসের Admin session বন্ধ করা হয়েছে।")

    # --- Owner-only additional login factors (values are hashed and never returned) ---
    @app.get("/api/v1/admin/security/factors")
    @role_required("admin")
    def admin_security_factors_get():
        actor = current_user()
        rows = get_db().execute("SELECT id,label,created_at FROM admin_security_factors WHERE user_id=? ORDER BY id", (actor["id"],)).fetchall()
        return _ok([dict(row) for row in rows])

    @app.post("/api/v1/admin/security/factors")
    @role_required("admin")
    def admin_security_factors_add():
        actor = current_user(); payload = _json_body()
        label = str(payload.get("label", "")).strip()[:80]
        value = str(payload.get("value", ""))
        if len(label) < 2 or len(label) > 60: return _err("Security field-এর নাম ২ থেকে ৬০ অক্ষরের মধ্যে হতে হবে।")
        if len(value) < 6 or len(value) > 200: return _err("Security value ৬ থেকে ২০০ অক্ষরের মধ্যে হতে হবে।")
        if get_db().execute("SELECT COUNT(*) FROM admin_security_factors WHERE user_id=?", (actor["id"],)).fetchone()[0] >= 10:
            return _err("সর্বোচ্চ ১০টি অতিরিক্ত Security field রাখা যাবে।", 409)
        try:
            get_db().execute("INSERT INTO admin_security_factors(user_id,label,secret_hash) VALUES(?,?,?)", (actor["id"], label, generate_password_hash(value)))
        except Exception:
            return _err("এই নামে Security field আগে থেকেই আছে অথবা সংরক্ষণ করা যায়নি।", 409)
        return _ok(message="নতুন অতিরিক্ত Admin security field যোগ হয়েছে। পরবর্তী Admin login-এ এটি দিতে হবে।", status=201)

    @app.delete("/api/v1/admin/security/factors/<int:factor_id>")
    @role_required("admin")
    def admin_security_factors_delete(factor_id):
        actor = current_user()
        cur = get_db().execute("DELETE FROM admin_security_factors WHERE id=? AND user_id=?", (factor_id, actor["id"]))
        if not cur.rowcount: return _err("Security field পাওয়া যায়নি।", 404)
        return _ok(message="অতিরিক্ত Admin security field মুছে ফেলা হয়েছে।")

    # --- Deleted account email permission ---
    @app.get("/api/v1/admin/deleted-account-emails")
    @role_required("admin")
    def deleted_account_emails_get():
        rows = get_db().execute("SELECT email,status,reason,deleted_at,updated_at FROM blocked_account_emails ORDER BY deleted_at DESC").fetchall()
        return _ok([dict(row) for row in rows])

    @app.post("/api/v1/admin/deleted-account-emails/allow")
    @role_required("admin")
    def deleted_account_email_allow():
        payload = _json_body(); actor = current_user()
        email = str(payload.get("email", "")).strip().lower()
        if not re_full_email(email): return _err("সঠিক Gmail/Email ঠিকানা দিন।")
        row = get_db().execute("SELECT id FROM users WHERE email=? COLLATE NOCASE AND status='deleted'", (email,)).fetchone()
        if not row: return _err("এই Email-এর Admin-deleted account পাওয়া যায়নি।", 404)
        get_db().execute("UPDATE blocked_account_emails SET status='allowed',updated_by=?,updated_at=CURRENT_TIMESTAMP WHERE email=? COLLATE NOCASE", (actor["id"], email))
        return _ok({"email": email}, "এই Email দিয়ে আবার account খোলার অনুমতি দেওয়া হয়েছে।")

    @app.post("/api/v1/admin/deleted-account-emails/block")
    @role_required("admin")
    def deleted_account_email_block():
        payload = _json_body(); actor = current_user()
        email = str(payload.get("email", "")).strip().lower()
        if not re_full_email(email): return _err("সঠিক Email ঠিকানা দিন।")
        db = get_db()
        deleted = db.execute("SELECT id FROM users WHERE email=? COLLATE NOCASE AND status='deleted'", (email,)).fetchone()
        if not deleted: return _err("এই Email-এর deleted account পাওয়া যায়নি।", 404)
        db.execute("INSERT INTO blocked_account_emails(email,status,reason,deleted_by,deleted_at,updated_by,updated_at) VALUES(?,'blocked','Account deleted by Admin',?,CURRENT_TIMESTAMP,?,CURRENT_TIMESTAMP) ON CONFLICT(email) DO UPDATE SET status='blocked',updated_by=excluded.updated_by,updated_at=CURRENT_TIMESTAMP", (email, actor["id"], actor["id"]))
        return _ok(message="Email পুনরায় ব্যবহারের অনুমতি বন্ধ করা হয়েছে।")

    # --- Contact inbox and email reply ---
    @app.post("/api/v1/admin/contact-messages/<int:message_id>/reply")
    @role_required("admin")
    def admin_contact_reply(message_id):
        payload = _json_body(); actor = current_user(); db = get_db()
        message = db.execute("SELECT * FROM contact_messages WHERE id=?", (message_id,)).fetchone()
        if not message: return _err("Contact message পাওয়া যায়নি।", 404)
        body = str(payload.get("body", "")).strip()[:8000]
        if not body: return _err("Reply লিখুন।")
        reply_id = db.execute("INSERT INTO contact_replies(message_id,admin_id,body,email_status) VALUES(?,?,?,'pending')", (message_id, actor["id"], body)).lastrowid
        try:
            from .mailer import send_email
            send_email(message["email"], "TOTTHO Support: " + str(message["subject"])[:120],
                       f"প্রিয় {message['name']},\n\n{body}\n\n— TOTTHO Support")
            db.execute("UPDATE contact_replies SET email_status='sent' WHERE id=?", (reply_id,))
            db.execute("UPDATE contact_messages SET status='replied' WHERE id=?", (message_id,))
        except Exception as exc:
            current_app.logger.exception("Contact reply email failed")
            db.execute("UPDATE contact_replies SET email_status='failed' WHERE id=?", (reply_id,))
            return _err("Reply সংরক্ষণ হয়েছে, কিন্তু Email পাঠানো যায়নি। SMTP সেটিংস পরীক্ষা করে আবার চেষ্টা করুন।", 503)
        return _ok({"reply_id": reply_id}, "Reply সংরক্ষণ করে ব্যবহারকারীর Gmail-এ পাঠানো হয়েছে।")

    # --- Separate delegated staff accounts with page-scoped access ---
    STAFF_ALLOWED_PAGES = STAFF_ALLOWED_PAGE_IDS

    @app.get("/api/v1/admin/staff")
    @role_required("admin")
    def admin_staff_list():
        rows = get_db().execute(
            "SELECT u.id,u.email,u.status,p.display_name FROM users u "
            "JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id "
            "LEFT JOIN user_profiles p ON p.user_id=u.id WHERE r.name='staff' ORDER BY u.created_at DESC"
        ).fetchall()
        output = []
        for row in rows:
            item = dict(row); item["page_ids"] = [int(x[0]) for x in get_db().execute("SELECT page_id FROM staff_page_access WHERE user_id=? ORDER BY page_id", (row["id"],)).fetchall()]
            output.append(item)
        return _ok(output)

    @app.post("/api/v1/admin/staff")
    @role_required("admin")
    def admin_staff_create():
        payload = _json_body(); actor = current_user(); db = get_db()
        email = str(payload.get("email", "")).strip().lower()
        name = str(payload.get("display_name", "")).strip()[:80]
        password = str(payload.get("password", ""))
        try: page_ids = sorted({int(x) for x in payload.get("page_ids", [])})
        except (TypeError, ValueError): return _err("অনুমোদিত পেজ নির্বাচন সঠিক নয়।")
        if not re_full_email(email): return _err("সঠিক Gmail/Email ঠিকানা দিন।")
        if email == configured_owner_email(): return _err("মূল Admin Gmail কর্মী account হিসেবে ব্যবহার করা যাবে না।", 403)
        blocked = db.execute("SELECT status FROM blocked_account_emails WHERE email=? COLLATE NOCASE", (email,)).fetchone()
        if blocked and blocked["status"] == "blocked": return _err("এই Gmail Admin দ্বারা ব্লক করা হয়েছে।", 403)
        if not name: return _err("কর্মীর নাম লিখুন।")
        if len(password) < 10 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
            return _err("Password কমপক্ষে ১০ অক্ষরের এবং অক্ষর-সংখ্যা মেশানো হতে হবে।")
        if not page_ids or any(page_id not in STAFF_ALLOWED_PAGES for page_id in page_ids):
            return _err("অন্তত একটি অনুমোদিত কাজের পেজ বাছুন। Security, Settings বা Owner পেজ কর্মীকে দেওয়া যাবে না।")
        if db.execute("SELECT 1 FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone(): return _err("এই Email আগে থেকেই একটি account-এ আছে।", 409)
        base = _normal_username(email.split("@", 1)[0]) or "staff"
        username = base; suffix = 2
        while db.execute("SELECT 1 FROM user_profiles WHERE username=? COLLATE NOCASE", (username,)).fetchone():
            username = f"{base[:24]}{suffix}"; suffix += 1
        user_id = db.execute("INSERT INTO users(email,status,email_verified_at) VALUES(?,'active',CURRENT_TIMESTAMP)", (email,)).lastrowid
        db.execute("INSERT INTO user_profiles(user_id,display_name,username) VALUES(?,?,?)", (user_id, name, username))
        db.execute("INSERT INTO auth_credentials(user_id,password_hash) VALUES(?,?)", (user_id, generate_password_hash(password)))
        role_id = db.execute("SELECT id FROM roles WHERE name='staff'").fetchone()[0]
        db.execute("INSERT INTO user_roles(user_id,role_id) VALUES(?,?)", (user_id, role_id))
        db.executemany("INSERT INTO staff_page_access(user_id,page_id,created_by) VALUES(?,?,?)", [(user_id, page_id, actor["id"]) for page_id in page_ids])
        db.execute("INSERT INTO audit_logs(actor_id,action,resource_type,resource_id,metadata_json) VALUES(?,?,?,?,?)", (actor["id"], "staff.created", "user", str(user_id), json.dumps({"page_ids": page_ids}, ensure_ascii=False)))
        return _ok({"id": user_id}, "সীমিত-অ্যাক্সেস কর্মী account তৈরি হয়েছে।", 201)

    @app.put("/api/v1/admin/staff/<int:user_id>/access")
    @role_required("admin")
    def admin_staff_access_update(user_id):
        payload = _json_body(); actor = current_user(); db = get_db()
        try: page_ids = sorted({int(x) for x in payload.get("page_ids", [])})
        except (TypeError, ValueError): return _err("পেজ নির্বাচন সঠিক নয়।")
        row = db.execute("SELECT u.id FROM users u JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id WHERE u.id=? AND r.name='staff'", (user_id,)).fetchone()
        if not row: return _err("কর্মী account পাওয়া যায়নি।", 404)
        if any(page_id not in STAFF_ALLOWED_PAGES for page_id in page_ids): return _err("Owner/Security page কর্মীকে দেওয়া যাবে না।")
        db.execute("DELETE FROM staff_page_access WHERE user_id=?", (user_id,))
        db.executemany("INSERT INTO staff_page_access(user_id,page_id,created_by) VALUES(?,?,?)", [(user_id, page_id, actor["id"]) for page_id in page_ids])
        return _ok(message="কর্মীর পেজ access আপডেট হয়েছে।")

    @app.delete("/api/v1/admin/staff/<int:user_id>")
    @role_required("admin")
    def admin_staff_revoke(user_id):
        db = get_db()
        row = db.execute("SELECT u.id FROM users u JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id WHERE u.id=? AND r.name='staff'", (user_id,)).fetchone()
        if not row: return _err("কর্মী account পাওয়া যায়নি।", 404)
        db.execute("UPDATE users SET status='suspended',updated_at=CURRENT_TIMESTAMP WHERE id=?", (user_id,))
        db.execute("DELETE FROM staff_page_access WHERE user_id=?", (user_id,))
        db.execute("UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=? AND revoked_at IS NULL", (user_id,))
        return _ok(message="কর্মীর access বাতিল এবং account বন্ধ করা হয়েছে।")

    @app.get("/auth/google")
    def auth_google_start():
        nonsecret, secret=_get_runtime()
        client_id=nonsecret.get("GOOGLE_CLIENT_ID") or current_app.config.get("GOOGLE_CLIENT_ID")
        client_secret=secret.get("GOOGLE_CLIENT_SECRET") or current_app.config.get("GOOGLE_CLIENT_SECRET")
        if not client_id or not client_secret:return redirect("/login?oauth=google_not_configured")
        state=secrets.token_urlsafe(28); session["oauth_google_state"]=state
        params={"client_id":client_id,"redirect_uri":request.url_root.rstrip("/")+"/auth/google/callback","response_type":"code","scope":"openid email profile","state":state,"prompt":"select_account"}
        return redirect("https://accounts.google.com/o/oauth2/v2/auth?"+urllib.parse.urlencode(params))

    @app.get("/auth/google/callback")
    def auth_google_callback():
        oauth_email = ""
        if not secrets.compare_digest(str(request.args.get("state","")),str(session.pop("oauth_google_state",""))):return _err("Google OAuth state যাচাই ব্যর্থ।",400)
        nonsecret,secret=_get_runtime(); client_id=nonsecret.get("GOOGLE_CLIENT_ID") or current_app.config.get("GOOGLE_CLIENT_ID"); client_secret=secret.get("GOOGLE_CLIENT_SECRET") or current_app.config.get("GOOGLE_CLIENT_SECRET")
        if not client_id or not client_secret:return redirect("/login")
        token_data=urllib.parse.urlencode({"code":request.args.get("code",""),"client_id":client_id,"client_secret":client_secret,"redirect_uri":request.url_root.rstrip("/")+"/auth/google/callback","grant_type":"authorization_code"}).encode()
        try:
            req=urllib.request.Request("https://oauth2.googleapis.com/token",data=token_data,headers={"Content-Type":"application/x-www-form-urlencoded"})
            token=json.loads(urllib.request.urlopen(req,timeout=15).read().decode()); req=urllib.request.Request("https://openidconnect.googleapis.com/v1/userinfo",headers={"Authorization":"Bearer "+token["access_token"]}); info=json.loads(urllib.request.urlopen(req,timeout=15).read().decode())
            if not info.get("email") or not info.get("email_verified"):return redirect("/login?oauth=google_email_unverified")
            oauth_email = str(info.get("email", "")).strip().lower()
            uid=_create_oauth_user("google",str(info["sub"]),info["email"],info.get("name"))
            roles = [r[0] for r in get_db().execute("SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=?", (uid,)).fetchall()]
            if "admin" in roles:
                if str(info["email"]).lower() != configured_owner_email(): return redirect("/login?oauth=owner_email_only")
                if get_db().execute("SELECT 1 FROM admin_security_factors WHERE user_id=? LIMIT 1", (uid,)).fetchone(): return redirect("/login?oauth=admin_use_password")
            login_user(uid)
            from .security import current_user as _current_user, staff_pages as _staff_pages
            logged = _current_user()
            if logged and "staff" in logged.get("roles", []):
                pages = _staff_pages(uid); return redirect("/staff") if pages else redirect("/login?oauth=staff_no_access")
            return redirect("/")
        except ValueError as exc:
            if str(exc) == "ACCOUNT_EMAIL_BLOCKED":
                try:
                    from .mailer import send_deleted_account_notice
                    if oauth_email: send_deleted_account_notice(oauth_email)
                except Exception: current_app.logger.exception("Deleted-account OAuth notice email failed")
                return redirect("/signup?error=account_deleted")
            if str(exc) == "ACCOUNT_SUSPENDED": return redirect("/login?error=account_suspended")
            if str(exc) == "OWNER_ACCOUNT_ONLY": return redirect("/login?error=owner_email_only")
            current_app.logger.warning("Google OAuth account blocked: %s", exc); return redirect("/login?oauth=google_failed")
        except Exception:
            current_app.logger.exception("Google OAuth callback failed"); return redirect("/login?oauth=google_failed")

    @app.get("/auth/facebook")
    def auth_facebook_start():
        nonsecret,secret=_get_runtime(); app_id=nonsecret.get("FACEBOOK_APP_ID",""); app_secret=secret.get("FACEBOOK_APP_SECRET","")
        if not app_id or not app_secret:return redirect("/login?oauth=facebook_not_configured")
        state=secrets.token_urlsafe(28); session["oauth_facebook_state"]=state
        params={"client_id":app_id,"redirect_uri":request.url_root.rstrip("/")+"/auth/facebook/callback","state":state,"scope":"email,public_profile","response_type":"code"}
        return redirect("https://www.facebook.com/v27.0/dialog/oauth?"+urllib.parse.urlencode(params))

    @app.get("/auth/facebook/callback")
    def auth_facebook_callback():
        oauth_email = ""
        if not secrets.compare_digest(str(request.args.get("state","")),str(session.pop("oauth_facebook_state",""))):return _err("Facebook OAuth state যাচাই ব্যর্থ।",400)
        nonsecret,secret=_get_runtime(); app_id=nonsecret.get("FACEBOOK_APP_ID",""); app_secret=secret.get("FACEBOOK_APP_SECRET","")
        if not app_id or not app_secret:return redirect("/login")
        try:
            params={"client_id":app_id,"client_secret":app_secret,"redirect_uri":request.url_root.rstrip("/")+"/auth/facebook/callback","code":request.args.get("code","")}
            token_url="https://graph.facebook.com/v27.0/oauth/access_token?"+urllib.parse.urlencode(params)
            token=json.loads(urllib.request.urlopen(token_url,timeout=15).read().decode())
            info=json.loads(urllib.request.urlopen("https://graph.facebook.com/v27.0/me?fields=id,name,email&access_token="+urllib.parse.quote(token["access_token"]),timeout=15).read().decode())
            if not info.get("email"):return redirect("/login?oauth=facebook_email_missing")
            oauth_email = str(info.get("email", "")).strip().lower()
            uid=_create_oauth_user("facebook",str(info["id"]),info["email"],info.get("name"))
            roles = [r[0] for r in get_db().execute("SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=?", (uid,)).fetchall()]
            if "admin" in roles:
                if str(info["email"]).lower() != configured_owner_email(): return redirect("/login?oauth=owner_email_only")
                if get_db().execute("SELECT 1 FROM admin_security_factors WHERE user_id=? LIMIT 1", (uid,)).fetchone(): return redirect("/login?oauth=admin_use_password")
            login_user(uid)
            from .security import current_user as _current_user, staff_pages as _staff_pages
            logged = _current_user()
            if logged and "staff" in logged.get("roles", []):
                pages = _staff_pages(uid); return redirect("/staff") if pages else redirect("/login?oauth=staff_no_access")
            return redirect("/")
        except ValueError as exc:
            if str(exc) == "ACCOUNT_EMAIL_BLOCKED":
                try:
                    from .mailer import send_deleted_account_notice
                    if oauth_email: send_deleted_account_notice(oauth_email)
                except Exception: current_app.logger.exception("Deleted-account OAuth notice email failed")
                return redirect("/signup?error=account_deleted")
            if str(exc) == "ACCOUNT_SUSPENDED": return redirect("/login?error=account_suspended")
            if str(exc) == "OWNER_ACCOUNT_ONLY": return redirect("/login?error=owner_email_only")
            current_app.logger.warning("Facebook OAuth account blocked: %s", exc); return redirect("/login?oauth=facebook_failed")
        except Exception:
            current_app.logger.exception("Facebook OAuth callback failed"); return redirect("/login?oauth=facebook_failed")


def re_full_email(value):
    import re
    return bool(re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value or ""))


def is_gmail_address(value):
    return re_full_email(value) and str(value).strip().lower().endswith("@gmail.com")
