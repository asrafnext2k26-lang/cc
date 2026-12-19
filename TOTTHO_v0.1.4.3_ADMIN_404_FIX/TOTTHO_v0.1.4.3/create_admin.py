from __future__ import annotations

import getpass
import re
from app import create_app
from app.db import get_db
from werkzeug.security import generate_password_hash


def main() -> None:
    app = create_app()
    with app.app_context():
        email = input("প্রথম Admin-এর ইমেইল: ").strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            raise SystemExit("সঠিক ইমেইল ঠিকানা দিন।")
        password = getpass.getpass("নতুন Admin password (কমপক্ষে ১০ অক্ষর): ")
        if len(password) < 10 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
            raise SystemExit("পাসওয়ার্ড কমপক্ষে ১০ অক্ষরের হতে হবে এবং অক্ষর ও সংখ্যা থাকতে হবে।")
        confirm = getpass.getpass("পাসওয়ার্ড আবার লিখুন: ")
        if password != confirm:
            raise SystemExit("দুইটি পাসওয়ার্ড মেলেনি।")
        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
        if existing:
            user_id = existing["id"]
            db.execute("UPDATE users SET status='active',email_verified_at=COALESCE(email_verified_at,CURRENT_TIMESTAMP) WHERE id=?", (user_id,))
            db.execute("INSERT INTO auth_credentials(user_id,password_hash,password_updated_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET password_hash=excluded.password_hash,password_updated_at=CURRENT_TIMESTAMP", (user_id, generate_password_hash(password)))
            db.execute("INSERT OR IGNORE INTO user_profiles(user_id,display_name,username) VALUES(?,?,?)", (user_id, "TOTTHO Admin", f"admin-{user_id}"))
        else:
            user_id = db.execute("INSERT INTO users(email,status,email_verified_at) VALUES(?,'active',CURRENT_TIMESTAMP)", (email,)).lastrowid
            db.execute("INSERT INTO auth_credentials(user_id,password_hash) VALUES(?,?)", (user_id, generate_password_hash(password)))
            db.execute("INSERT INTO user_profiles(user_id,display_name,username) VALUES(?,?,?)", (user_id, "TOTTHO Admin", f"admin-{user_id}"))
        admin_role = db.execute("SELECT id FROM roles WHERE name='admin'").fetchone()
        if not admin_role:
            raise SystemExit("Admin role পাওয়া যায়নি। Database seed সম্পন্ন হয়েছে কি না পরীক্ষা করুন।")
        db.execute("INSERT OR IGNORE INTO user_roles(user_id,role_id) VALUES(?,?)", (user_id, admin_role["id"]))
        db.execute("INSERT INTO audit_logs(actor_id,action,resource_type,resource_id,metadata_json) VALUES(?,?,?,?,?)", (user_id, "bootstrap.admin_created", "user", str(user_id), "{}"))
        db.commit()
        print("\nAdmin account প্রস্তুত।")
        print("Login URL: http://127.0.0.1:5000/login")
        print("Admin URL: http://127.0.0.1:5000" + app.config["ADMIN_BASE_PATH"])
        print("Password কোথাও plain text-এ সংরক্ষণ করা হয়নি।")


if __name__ == "__main__":
    main()
