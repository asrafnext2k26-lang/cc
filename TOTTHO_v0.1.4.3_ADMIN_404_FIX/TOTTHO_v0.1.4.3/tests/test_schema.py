import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_schema_builds_and_contains_core_tables():
    connection = sqlite3.connect(":memory:")
    connection.executescript((ROOT / "app" / "schema.sql").read_text(encoding="utf-8"))
    names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    expected = {
        "users", "user_profiles", "auth_credentials", "auth_sessions", "email_otps",
        "articles", "article_blocks", "videos", "categories", "comments", "ratings",
        "saved_articles", "reading_history", "media_assets", "content_media",
        "banner_settings", "banner_items", "homepage_sections", "navigation_items",
        "footer_sections", "static_pages", "site_settings", "content_translations", "audit_logs", "reports",
    }
    assert expected.issubset(names)
    assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    connection.close()
