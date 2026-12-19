from __future__ import annotations
import smtplib
from email.message import EmailMessage
from flask import current_app


def _smtp_settings():
    smtp = dict(current_app.config)
    try:
        from .admin_features import _get_runtime
        nonsecret, secret = _get_runtime()
        for key in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_FROM", "SMTP_USE_TLS"):
            if key in nonsecret:
                smtp[key] = nonsecret[key]
        if secret.get("SMTP_PASSWORD"):
            smtp["SMTP_PASSWORD"] = secret["SMTP_PASSWORD"]
    except Exception:
        current_app.logger.exception("Could not load DB-based SMTP config")
    return smtp


def send_email(to_email: str, subject: str, body: str) -> bool:
    smtp = _smtp_settings()
    host = str(smtp.get("SMTP_HOST", "")).strip()
    if not host:
        raise RuntimeError("SMTP is not configured. Configure SMTP in Admin Email settings.")
    message = EmailMessage()
    message["Subject"] = subject[:180]
    message["From"] = smtp.get("SMTP_FROM") or smtp.get("SMTP_USER")
    message["To"] = to_email
    message.set_content(body)
    with smtplib.SMTP(host, int(smtp.get("SMTP_PORT", 587)), timeout=20) as server:
        if smtp.get("SMTP_USE_TLS", True):
            server.starttls()
        if smtp.get("SMTP_USER"):
            server.login(smtp["SMTP_USER"], smtp.get("SMTP_PASSWORD", ""))
        server.send_message(message)
    return True


def send_otp_email(email: str, otp: str, purpose: str) -> bool:
    smtp = _smtp_settings()
    host = str(smtp.get("SMTP_HOST", "")).strip()
    if not host:
        if current_app.config.get("DEV_SHOW_OTP"):
            current_app.logger.warning("Development OTP for %s (%s): %s", email, purpose, otp)
            return False
        raise RuntimeError("SMTP is not configured. Configure SMTP in .env before production use.")
    subject = "TOTTHO verification code"
    action = "অ্যাকাউন্ট যাচাই" if purpose == "signup" else "পাসওয়ার্ড পরিবর্তন"
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = smtp.get("SMTP_FROM") or smtp.get("SMTP_USER")
    message["To"] = email
    message.set_content(
        f"TOTTHO {action} কোড: {otp}\n\nকোডটি {current_app.config['OTP_TTL_MINUTES']} মিনিট পর্যন্ত কার্যকর থাকবে।\n"
        "আপনি এই অনুরোধ না করলে এই ইমেইল উপেক্ষা করুন।"
    )
    with smtplib.SMTP(host, int(smtp.get("SMTP_PORT", 587)), timeout=15) as server:
        if smtp.get("SMTP_USE_TLS", True):
            server.starttls()
        if smtp.get("SMTP_USER"):
            server.login(smtp["SMTP_USER"], smtp.get("SMTP_PASSWORD", ""))
        server.send_message(message)
    return True


def send_deleted_account_notice(email: str) -> bool:
    subject = "TOTTHO Account Registration Notice"
    body = (
        "আপনার এই Gmail ঠিকানাটি দিয়ে আগে TOTTHO-তে একটি অ্যাকাউন্ট খোলা হয়েছিল এবং পরে Admin সেটি delete করেছেন।\n\n"
        "তাই Admin পুনরায় অনুমতি না দেওয়া পর্যন্ত এই Gmail দিয়ে নতুন অ্যাকাউন্ট খোলা যাবে না।\n"
        "নতুন অ্যাকাউন্ট খুলতে অন্য একটি Gmail ব্যবহার করুন।\n\n"
        "আপনি মনে করলে এটি ভুল হয়েছে, TOTTHO Support-এর সঙ্গে যোগাযোগ করুন।"
    )
    return send_email(email, subject, body)
