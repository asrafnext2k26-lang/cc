from __future__ import annotations
import json
import sqlite3
from pathlib import Path
from flask import current_app, g


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        db_path = Path(current_app.config["DATABASE_PATH"])
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, timeout=20)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        g.db = conn
    return g.db


def close_db(error=None):
    conn = g.pop("db", None)
    if conn is not None:
        try:
            if error is None:
                conn.commit()
            else:
                conn.rollback()
        finally:
            conn.close()


def init_db():
    conn = get_db()
    schema_path = Path(current_app.root_path) / "schema.sql"
    conn.executescript(schema_path.read_text(encoding="utf-8"))
    seed_db(conn)
    conn.commit()


def seed_db(conn):
    roles = [
        ("reader", "Can read and interact with public content"),
        ("creator", "Can draft and publish own articles and videos"),
        ("moderator", "Can moderate community content"),
        ("admin", "Full platform administration"),
    ]
    conn.executemany("INSERT OR IGNORE INTO roles(name, description) VALUES(?,?)", roles)
    conn.execute("INSERT OR IGNORE INTO roles(name, description) VALUES('staff','Restricted workspace access assigned by the owner')")
    permissions = [
        ("article.create", "Create own articles"), ("article.edit_own", "Edit own articles"),
        ("article.publish", "Publish own content"), ("content.moderate", "Moderate content"),
        ("user.manage", "Manage users"), ("roles.manage", "Manage roles and permissions"),
        ("cms.manage", "Manage public website presentation"), ("settings.manage", "Manage system settings"),
        ("audit.read", "Read audit logs"),
    ]
    conn.executemany("INSERT OR IGNORE INTO permissions(code, description) VALUES(?,?)", permissions)
    # Every registered member can create content in v0.1.0; admin and moderator receive extra rights.
    reader_role = conn.execute("SELECT id FROM roles WHERE name='reader'").fetchone()[0]
    creator_role = conn.execute("SELECT id FROM roles WHERE name='creator'").fetchone()[0]
    conn.execute("INSERT OR IGNORE INTO role_permissions(role_id,permission_id) SELECT ?,id FROM permissions WHERE code IN ('article.create','article.edit_own','article.publish')", (creator_role,))
    conn.execute("INSERT OR IGNORE INTO role_permissions(role_id,permission_id) SELECT ?,id FROM permissions WHERE code IN ('content.moderate')", (conn.execute("SELECT id FROM roles WHERE name='moderator'").fetchone()[0],))
    admin_id = conn.execute("SELECT id FROM roles WHERE name='admin'").fetchone()[0]
    conn.execute("INSERT OR IGNORE INTO role_permissions(role_id,permission_id) SELECT ?,id FROM permissions", (admin_id,))
    conn.execute("INSERT OR IGNORE INTO banner_settings(id) VALUES(1)")
    conn.execute("INSERT OR IGNORE INTO ai_search_configs(id) VALUES(1)")
    # Homepage sections are intentionally empty; Admin builds the real homepage.

    defaults = {
        "site_name": "TOTTHO",
        "site_tagline": "জানুন, পড়ুন, শেয়ার করুন",
        "article_access_policy": "login_required",
        "allow_user_publish": True,
        "maintenance_mode": False,
    }
    for key, value in defaults.items():
        conn.execute("INSERT OR IGNORE INTO site_settings(setting_key,setting_value_json,is_public) VALUES(?,?,1)",
                     (key, json.dumps(value, ensure_ascii=False)))

    # No demo content is seeded. Existing categories, posts, accounts and media are never deleted during startup.
    # The content tables remain empty until the owner/admin publishes real content.

    # Preserve deleted email addresses as blocked until the owner explicitly releases them.
    conn.execute("INSERT OR IGNORE INTO blocked_account_emails(email,status,reason) SELECT email,'blocked','Account previously deleted by Admin' FROM users WHERE status='deleted'")
    # Pin the one primary Admin email as the owner login identity on existing installations.
    owner = conn.execute("SELECT u.email FROM users u JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id WHERE r.name='admin' AND u.status='active' ORDER BY u.id LIMIT 1").fetchone()
    if owner:
        conn.execute("INSERT OR IGNORE INTO site_settings(setting_key,setting_value_json,is_public) VALUES('admin_owner_email',?,0)", (json.dumps(owner['email'].lower()),))

    # Default menus are stored in the CMS database and are editable by admins.
    menu_id = conn.execute("SELECT id FROM navigation_menus WHERE location='header'").fetchone()
    if not menu_id:
        mid = conn.execute("INSERT INTO navigation_menus(location,title,is_published) VALUES('header','Main Navigation',1)").lastrowid
        for pos, (label, target) in enumerate([("হোম","/"),("বিষয়সমূহ","/topics"),("জনপ্রিয়","/popular"),("ফ্রি","/free"),("ভিডিও","/videos")]):
            conn.execute("INSERT INTO navigation_items(menu_id,label,target_type,target_value,position,is_visible) VALUES(?,?,'internal',?,?,1)", (mid,label,target,pos))

    # Footer columns, social links and copyright are all created by Admin.

    for key,title,body in [
        ("about","আমাদের সম্পর্কে","TOTTHO একটি বাংলা Article Publishing & Reading Social Platform। এখানে পাঠক জ্ঞানভিত্তিক লেখা পড়তে এবং সদস্যরা নিজস্ব লেখা প্রকাশ করতে পারবেন।"),
        ("privacy","গোপনীয়তা নীতি","TOTTHO ব্যবহারকারীর ব্যক্তিগত তথ্য সুরক্ষায় প্রয়োজনীয় প্রযুক্তিগত ও সাংগঠনিক ব্যবস্থা গ্রহণ করবে। প্রকাশের আগে সাইট পরিচালকের যোগাযোগ ও তথ্য-সংরক্ষণ নীতি যুক্ত করুন।"),
        ("terms","ব্যবহারের শর্ত","অন্যের কপিরাইট লঙ্ঘন, ক্ষতিকর বা বেআইনি কনটেন্ট প্রকাশ করা যাবে না। পূর্ণ শর্ত প্রকাশের আগে পর্যালোচনা করুন।"),
        ("community-guidelines","কমিউনিটি গাইডলাইন","সম্মানজনক আলোচনা করুন। ভুয়া তথ্য, হয়রানি, স্প্যাম ও কপিরাইট লঙ্ঘন এড়িয়ে চলুন।"),
        ("help","সহায়তা","অ্যাকাউন্ট, লেখা প্রকাশ বা রিপোর্ট বিষয়ে সহায়তার জন্য যোগাযোগ ফর্ম ব্যবহার করুন।")]:
        conn.execute("INSERT OR IGNORE INTO static_pages(slug,title,body_blocks_json,status) VALUES(?,?,?,'published')", (key,title,json.dumps([{"type":"paragraph","text":body}],ensure_ascii=False)))
