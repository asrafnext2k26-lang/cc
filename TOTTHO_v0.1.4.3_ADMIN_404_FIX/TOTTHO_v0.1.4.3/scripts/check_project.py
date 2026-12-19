from __future__ import annotations

import ast
import importlib.util
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
failures: list[str] = []

# 1. Python syntax
for py_file in ROOT.rglob("*.py"):
    if any(part in {".venv", "__pycache__"} for part in py_file.parts):
        continue
    try:
        ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    except SyntaxError as exc:
        failures.append(f"Python syntax: {py_file.relative_to(ROOT)}:{exc.lineno} {exc.msg}")

# 2. Canonical page map (load without importing app/__init__.py)
spec = importlib.util.spec_from_file_location("page_registry", ROOT / "app" / "page_registry.py")
registry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(registry)
pages = registry.PAGES
if len(pages) != 93:
    failures.append(f"Expected 93 pages; found {len(pages)}")
if len({p["id"] for p in pages}) != 93:
    failures.append("Page IDs are not unique")
if len({p["path"] for p in pages}) != 93:
    failures.append("Canonical paths are not unique")
expected = {"public": 25, "user": 13, "creator": 8, "admin": 47}
for group, count in expected.items():
    actual = sum(1 for page in pages if page["group"] == group)
    if actual != count:
        failures.append(f"Page group {group}: expected {count}, found {actual}")

# 3. Jinja syntax
try:
    from jinja2 import Environment, FileSystemLoader
    env = Environment(loader=FileSystemLoader(str(ROOT / "templates")))
    for name in ("base.html", "page.html", "error.html", "partials/article_card.html", "partials/video_card.html"):
        try:
            env.get_template(name)
        except Exception as exc:
            failures.append(f"Jinja template {name}: {exc}")
except ImportError:
    print("WARN: Jinja2 not installed; install requirements before template validation")

# 4. SQLite schema
try:
    conn = sqlite3.connect(":memory:")
    conn.executescript((ROOT / "app" / "schema.sql").read_text(encoding="utf-8"))
    broken = conn.execute("PRAGMA foreign_key_check").fetchall()
    if broken:
        failures.append(f"SQLite foreign-key check: {broken[:3]}")
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for table in ("users", "articles", "videos", "categories", "media_assets", "homepage_sections", "banner_settings", "audit_logs"):
        if table not in tables:
            failures.append(f"Missing database table: {table}")
    conn.close()
except sqlite3.Error as exc:
    failures.append(f"SQLite schema: {exc}")

# 5. Local-only image / frontend assets
for asset in (
    "static/css/app.css", "static/js/app.js", "static/image/logo-horizontal.png",
    "static/image/logo-mark.png", "static/image/favicon.png", "static/image/article-placeholder.svg",
    "static/image/video-placeholder.svg", "static/image/hero-placeholder.svg",
    "image/tottho-logo-horizontal.png", "image/tottho-logo-mark.png", "image/tottho-favicon.png",
):
    if not (ROOT / asset).is_file():
        failures.append(f"Missing local asset: {asset}")

frontend_files = list((ROOT / "templates").rglob("*.html")) + list((ROOT / "static").rglob("*.css")) + list((ROOT / "static").rglob("*.js"))
remote_asset_patterns = [
    re.compile(r"(?:src|href)\s*=\s*[\"']https?://", re.I),
    re.compile(r"@import\s+url\s*\(\s*[\"']?https?://", re.I),
    re.compile(r"url\(\s*[\"']?https?://", re.I),
    re.compile(r"fonts\.googleapis\.com|fonts\.gstatic\.com|cdnjs\.cloudflare\.com|unpkg\.com", re.I),
]
for file in frontend_files:
    content = file.read_text(encoding="utf-8")
    for pattern in remote_asset_patterns:
        if pattern.search(content):
            failures.append(f"Remote frontend asset reference found in {file.relative_to(ROOT)}: {pattern.pattern}")
            break

# 6. Page route map CSV
route_csv = ROOT / "docs" / "PAGE_ROUTE_MAP.csv"
if not route_csv.is_file():
    failures.append("Missing docs/PAGE_ROUTE_MAP.csv")
else:
    lines = route_csv.read_text(encoding="utf-8-sig").splitlines()
    if len(lines) != 94:
        failures.append(f"Route map should have header + 93 rows; found {len(lines)} lines")

# 7. JavaScript parser if Node.js is available
node = subprocess.run(["node", "--version"], capture_output=True, text=True) if __import__("shutil").which("node") else None
if node:
    result = subprocess.run(["node", "--check", str(ROOT / "static" / "js" / "app.js")], capture_output=True, text=True)
    if result.returncode:
        failures.append(f"JavaScript syntax: {result.stderr.strip()}")
else:
    print("WARN: Node.js not found; JavaScript syntax check skipped")

# 8. Regression checks for known Jinja and demo-seed defects.
for file in (ROOT / "templates" / "base.html", ROOT / "templates" / "page.html"):
    source = file.read_text(encoding="utf-8")
    if "section.items" in source:
        failures.append(f"Jinja dict-key collision remains in {file.relative_to(ROOT)}")
    if "section.config.sort" in source:
        failures.append(f"Jinja config key collision remains in {file.relative_to(ROOT)}")
seed_source = (ROOT / "app" / "db.py").read_text(encoding="utf-8")
if "demo_articles =" in seed_source or "INSERT OR IGNORE INTO users(email,status,email_verified_at)" in seed_source:
    failures.append("Demo content seed code remains in app/db.py")

# 9. Requested owner-control and profile regressions.
admin_source = (ROOT / "app" / "admin_features.py").read_text(encoding="utf-8")
route_source = (ROOT / "app" / "routes.py").read_text(encoding="utf-8")
app_source = (ROOT / "app" / "__init__.py").read_text(encoding="utf-8")
js_source = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
for endpoint in (
    "/api/v1/admin/users/<int:user_id>/full",
    "/api/v1/admin/articles/<int:article_id>/full",
    "/api/v1/admin/videos/<int:video_id>",
    "/api/v1/admin/categories/<int:category_id>/permanent",
    "/api/v1/admin/footer/extended",
    "/api/v1/admin/static-pages/<int:page_id>",
    "/api/v1/creator/analytics",
    "/auth/google",
    "/auth/facebook",
):
    if endpoint not in admin_source:
        failures.append(f"Missing expected owner-control endpoint: {endpoint}")
if "WHERE parent_id IS NULL AND is_active=1" not in route_source:
    failures.append("Homepage ticker must load only active main categories")
if 'request.path == app.config["ADMIN_BASE_PATH"]' not in app_source or '"/admin", encoding="utf-8"' not in app_source:
    failures.append("Hidden Admin route/bootstrap configuration is incomplete")
if "creator_avatar_url" not in route_source or "creator_cover_url" not in route_source:
    failures.append("User/Creator profile media URL binding is missing")
for handler in ("initProfileForms", "initAdminActions", "initAdminConfigForms", "initCreatorAnalytics"):
    if f"function {handler}" not in js_source:
        failures.append(f"Missing JavaScript workflow initializer: {handler}")
if "data-target-user-form" not in (ROOT / "templates" / "page.html").read_text(encoding="utf-8") or "avatar_media_id" not in admin_source or "cover_media_id" not in admin_source:
    failures.append("Full Admin user profile editor (including avatar/banner) is incomplete")
if "AND status='published'" not in route_source:
    failures.append("Public static pages must not expose draft pages")
if "@keyframes tottho-marquee{0%{transform:translateX(100vw)}100%{transform:translateX(-100%)}}" not in (ROOT / "static" / "css" / "app.css").read_text(encoding="utf-8"):
    failures.append("Homepage ticker must travel from off-screen right to fully off-screen left")

if failures:
    print("TOTTHO CHECK: FAILED")
    for failure in failures:
        print(" -", failure)
    raise SystemExit(1)

print("TOTTHO CHECK: PASSED")
print(f"Page templates: {len(pages)} (public 25, user 13, creator 8, admin 47)")
print("SQLite schema: valid")
print("Jinja templates: valid")
print("Local images and frontend assets: present; no remote frontend asset reference found")
print("Route map rows: 93")

# 10. v0.1.4 language, branding, social and progressive feed checks.
translation_source = (ROOT / "app" / "translation_service.py").read_text(encoding="utf-8")
base_source = (ROOT / "templates" / "base.html").read_text(encoding="utf-8")
page_source = (ROOT / "templates" / "page.html").read_text(encoding="utf-8")
css_source = (ROOT / "static" / "css" / "app.css").read_text(encoding="utf-8")
if "content_translations" not in (ROOT / "app" / "schema.sql").read_text(encoding="utf-8"):
    failures.append("Translation cache table is missing")
for token in ("data-language-first", "data-language-switch", "data-image-crop", "imageCropModal"):
    if token not in base_source:
        failures.append(f"Missing global UI element: {token}")
for token in ("TRANSLATION_PROVIDER", "TRANSLATION_API_KEY", "translate_many", "source_hash"):
    if token not in translation_source and token not in admin_source:
        failures.append(f"Missing translation integration element: {token}")
for token in ("site_banner_media_id", "site_banner_url", "data-open-crop", "data-home-source", "data-infinite-feed", "section-more-row"):
    if token not in route_source and token not in page_source:
        failures.append(f"Missing requested frontend/backend feature: {token}")
for icon_name in ("youtube", "facebook", "instagram", "tiktok", "x", "linkedin", "telegram", "whatsapp", "pinterest", "github", "discord", "website"):
    icon_path = ROOT / "static" / "image" / "social" / f"{icon_name}.svg"
    if not icon_path.is_file():
        failures.append(f"Missing local social icon: {icon_name}")
if "IntersectionObserver" not in js_source or "/api/v1/feed?" not in js_source:
    failures.append("Progressive feed loader is missing")
if "site_banner_media_id" not in admin_source:
    failures.append("Media delete cleanup for the site banner/logo is missing")

# 10. Persistent install data and single-owner security regressions.
app_factory = (ROOT / "app" / "__init__.py").read_text(encoding="utf-8")
security_source = (ROOT / "app" / "security.py").read_text(encoding="utf-8")
admin_features = (ROOT / "app" / "admin_features.py").read_text(encoding="utf-8")
routes_source = (ROOT / "app" / "routes.py").read_text(encoding="utf-8")
if "LOCALAPPDATA" not in app_factory or ".legacy_instance_migrated" not in app_factory:
    failures.append("Persistent shared data directory / one-time legacy migration is missing")
if "not is_owner_admin(user)" not in security_source:
    failures.append("Admin API owner-only identity guard is missing")
if "if not is_gmail_address(email)" not in admin_features:
    failures.append("Owner Gmail validation is missing")
if "STAFF_SCOPE_DENIED" not in security_source or "staff_page_for_request" not in security_source:
    failures.append("Staff page-scoped API authorization is missing")
for expected in ("blocked_account_emails", "contact_messages", "admin_subcategories"):
    if expected not in routes_source:
        failures.append(f"Expected Admin workflow data loader is missing: {expected}")
