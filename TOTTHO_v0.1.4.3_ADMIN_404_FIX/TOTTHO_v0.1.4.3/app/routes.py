from __future__ import annotations

import json
import mimetypes
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

from flask import (
    abort, current_app, flash, g, jsonify, redirect, render_template, request,
    send_from_directory, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from .content_utils import safe_video_embed, sanitize_rich_html, slugify
from .db import get_db
from .mailer import send_otp_email
from .page_registry import PAGE_BY_ID, PAGES, NAV_PUBLIC, NAV_USER, NAV_CREATOR, NAV_ADMIN_GROUPS
from .security import (
    api_login_required, current_user, hash_otp, login_user, logout_user,
    make_otp, password_is_strong, role_required, is_owner_admin,
    configured_owner_email, staff_has_page, staff_pages, STAFF_ALLOWED_PAGE_IDS,
)


# ---------------------------------------------------------------------------
# Common helpers
# ---------------------------------------------------------------------------

def api_ok(data=None, status=200, message=None):
    payload = {"ok": True, "data": data or {}}
    if message:
        payload["message"] = message
    return jsonify(payload), status


def api_error(message, status=400, code="BAD_REQUEST", extra=None):
    payload = {"ok": False, "error": {"code": code, "message": message}}
    if extra:
        payload["error"].update(extra)
    return jsonify(payload), status


def body_json():
    return request.get_json(silent=True) or {}


def log_audit(action, resource_type="", resource_id="", metadata=None):
    user = current_user()
    try:
        get_db().execute(
            "INSERT INTO audit_logs(actor_id,action,resource_type,resource_id,ip_hash,metadata_json) VALUES(?,?,?,?,?,?)",
            (
                user["id"] if user else None,
                action,
                resource_type,
                str(resource_id or ""),
                secrets.token_hex(16),
                json.dumps(metadata or {}, ensure_ascii=False),
            ),
        )
    except Exception:
        current_app.logger.exception("Could not write audit event")


def log_event(event_type, content_type=None, content_id=None, actor_id=None, visitor_key=None):
    get_db().execute(
        "INSERT INTO analytics_events(event_type,actor_id,content_type,content_id,visitor_key) VALUES(?,?,?,?,?)",
        (event_type, actor_id, content_type, content_id, visitor_key),
    )


def csrf_value():
    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


def get_setting(key, default=None):
    row = get_db().execute("SELECT setting_value_json FROM site_settings WHERE setting_key=?", (key,)).fetchone()
    if not row:
        return default
    try:
        return json.loads(row["setting_value_json"])
    except (TypeError, json.JSONDecodeError):
        return default


def set_setting(key, value, is_public=False, updated_by=None):
    get_db().execute(
        "INSERT INTO site_settings(setting_key,setting_value_json,is_public,updated_by,updated_at) VALUES(?,?,?,?,CURRENT_TIMESTAMP) "
        "ON CONFLICT(setting_key) DO UPDATE SET setting_value_json=excluded.setting_value_json,is_public=excluded.is_public,updated_by=excluded.updated_by,updated_at=CURRENT_TIMESTAMP",
        (key, json.dumps(value, ensure_ascii=False), 1 if is_public else 0, updated_by),
    )


def current_profile(user_id):
    return get_db().execute("SELECT * FROM user_profiles WHERE user_id=?", (user_id,)).fetchone()


def media_url(storage_key):
    return url_for("serve_media", storage_key=storage_key) if storage_key else url_for("static", filename="image/article-placeholder.svg")


def article_card(row):
    if not row:
        return None
    item = dict(row)
    item.setdefault("cover_url", None)
    item["cover_url"] = item.get("cover_url") or url_for("static", filename="image/article-placeholder.svg")
    item["url"] = url_for("page_8", slug=item["slug"])
    item["creator_url"] = url_for("page_10", username=item.get("username") or "tottho-editorial")
    return item


def video_card(row):
    if not row:
        return None
    item = dict(row)
    item["url"] = url_for("page_9", slug=item["slug"])
    item["creator_url"] = url_for("page_10", username=item.get("username") or "tottho-editorial")
    item["cover_url"] = url_for("static", filename="image/video-placeholder.svg")
    return item


def query_articles(limit=30, order="newest", category_id=None, author_id=None, q=None, status="published", offset=0):
    sql = """
      SELECT a.*, p.display_name, p.username,
        (SELECT m.storage_key FROM content_media cm JOIN media_assets m ON m.id=cm.media_id
          WHERE cm.entity_type='article' AND cm.entity_id=a.id AND cm.usage_role='cover' ORDER BY cm.id DESC LIMIT 1) AS cover_key,
        (SELECT c.name FROM article_categories ac JOIN categories c ON c.id=ac.category_id
          WHERE ac.article_id=a.id AND ac.is_primary=1 LIMIT 1) AS category_name
      FROM articles a JOIN user_profiles p ON p.user_id=a.author_id
    """
    args = []
    where = ["a.status=?"]
    args.append(status)
    if category_id:
        sql += " JOIN article_categories ac_filter ON ac_filter.article_id=a.id "
        where.append("ac_filter.category_id=?")
        args.append(category_id)
    if author_id:
        where.append("a.author_id=?")
        args.append(author_id)
    if q:
        where.append("(a.title LIKE ? OR a.excerpt LIKE ? OR EXISTS (SELECT 1 FROM article_blocks b WHERE b.article_id=a.id AND b.payload_json LIKE ?))")
        token = f"%{q}%"
        args.extend([token, token, token])
    sql += " WHERE " + " AND ".join(where)
    if order == "popular":
        sql += " ORDER BY a.view_count DESC, a.published_at DESC"
    else:
        sql += " ORDER BY COALESCE(a.published_at,a.created_at) DESC"
    sql += " LIMIT ? OFFSET ?"
    args.extend([limit, max(0, int(offset or 0))])
    rows = get_db().execute(sql, args).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["cover_url"] = media_url(item.get("cover_key"))
        item["url"] = url_for("page_8", slug=item["slug"])
        item["creator_url"] = url_for("page_10", username=item.get("username") or "tottho-editorial")
        result.append(item)
    language = request.cookies.get("tottho_language", "bn")
    if language in {"bn", "en"}:
        from .translation_service import translate_many
        result = translate_many("article", result, ("title", "excerpt"), language)
    return result


def query_videos(limit=30, author_id=None, q=None, offset=0):
    sql = "SELECT v.*,p.display_name,p.username FROM videos v JOIN user_profiles p ON p.user_id=v.author_id WHERE v.status='published'"
    args = []
    if author_id:
        sql += " AND v.author_id=?"
        args.append(author_id)
    if q:
        sql += " AND (v.title LIKE ? OR v.description LIKE ?)"
        args += [f"%{q}%", f"%{q}%"]
    sql += " ORDER BY COALESCE(v.published_at,v.created_at) DESC LIMIT ? OFFSET ?"
    args.extend([limit, max(0, int(offset or 0))])
    result = [video_card(row) for row in get_db().execute(sql, args).fetchall()]
    language = request.cookies.get("tottho_language", "bn")
    if language in {"bn", "en"} and result:
        from .translation_service import translate_many
        result = translate_many("video", result, ("title", "description"), language)
    return result


def get_categories_tree():
    rows = get_db().execute("SELECT * FROM categories WHERE is_active=1 ORDER BY sort_order,name").fetchall()
    items = [dict(row) for row in rows]
    by_id = {item["id"]: {**item, "children": []} for item in items}
    roots = []
    for item in items:
        node = by_id[item["id"]]
        if item["parent_id"] and item["parent_id"] in by_id:
            by_id[item["parent_id"]]["children"].append(node)
        else:
            roots.append(node)
    return roots


def get_article(slug):
    row = get_db().execute(
        "SELECT a.*,p.display_name,p.username,p.bio,p.user_id AS creator_id "
        "FROM articles a JOIN user_profiles p ON p.user_id=a.author_id WHERE a.slug=? AND a.status='published'",
        (slug,),
    ).fetchone()
    if not row:
        return None
    item = dict(row)
    item["cover_url"] = media_url(get_db().execute(
        "SELECT m.storage_key FROM content_media cm JOIN media_assets m ON m.id=cm.media_id "
        "WHERE cm.entity_type='article' AND cm.entity_id=? AND cm.usage_role='cover' ORDER BY cm.id DESC LIMIT 1",
        (row["id"],),
    ).fetchone()[0] if get_db().execute(
        "SELECT 1 FROM content_media WHERE entity_type='article' AND entity_id=? AND usage_role='cover' LIMIT 1", (row["id"],)
    ).fetchone() else None)
    blocks = get_db().execute("SELECT block_type,payload_json FROM article_blocks WHERE article_id=? ORDER BY position,id", (row["id"],)).fetchall()
    item["blocks"] = []
    for block in blocks:
        try:
            payload = json.loads(block["payload_json"] or "{}")
        except json.JSONDecodeError:
            payload = {}
        item["blocks"].append({"type": block["block_type"], **payload})
    item["categories"] = [dict(r) for r in get_db().execute(
        "SELECT c.* FROM categories c JOIN article_categories ac ON ac.category_id=c.id WHERE ac.article_id=? ORDER BY ac.is_primary DESC,c.name", (row["id"],)
    ).fetchall()]
    item["creator_url"] = url_for("page_10", username=item["username"] or "tottho-editorial")
    return item


def create_slug(table, title, exclude_id=None):
    base = slugify(title)
    candidate = base
    index = 2
    while True:
        sql = f"SELECT id FROM {table} WHERE slug=?"
        params = [candidate]
        if exclude_id:
            sql += " AND id<>?"
            params.append(exclude_id)
        if not get_db().execute(sql, params).fetchone():
            return candidate
        candidate = f"{base}-{index}"
        index += 1


def get_nav_items(location="header"):
    rows = get_db().execute(
        "SELECT ni.* FROM navigation_items ni JOIN navigation_menus nm ON nm.id=ni.menu_id "
        "WHERE nm.location=? AND nm.is_published=1 AND ni.is_visible=1 ORDER BY ni.position,ni.id",
        (location,),
    ).fetchall()
    return [dict(row) for row in rows]


def get_footer_sections():
    sections = get_db().execute("SELECT * FROM footer_sections WHERE is_visible=1 ORDER BY position,id").fetchall()
    result = []
    for section in sections:
        item = dict(section)
        item["items"] = [dict(row) for row in get_db().execute(
            "SELECT * FROM footer_items WHERE section_id=? ORDER BY position,id", (section["id"],)
        ).fetchall()]
        result.append(item)
    return result


def social_platform(url):
    try:
        parsed = urlparse(url if "://" in url else "https://" + url)
        host = (parsed.hostname or "").lower().removeprefix("www.")
    except ValueError:
        return "website"
    domains = {
        "youtube": ("youtube.com", "youtu.be", "youtube-nocookie.com"),
        "facebook": ("facebook.com", "fb.com", "fb.watch"),
        "instagram": ("instagram.com",), "tiktok": ("tiktok.com",),
        "x": ("x.com", "twitter.com"), "linkedin": ("linkedin.com",),
        "telegram": ("t.me", "telegram.me", "telegram.org"),
        "whatsapp": ("wa.me", "whatsapp.com"), "pinterest": ("pinterest.com", "pin.it"),
        "github": ("github.com",), "discord": ("discord.com", "discord.gg"),
    }
    for platform, candidates in domains.items():
        if any(host == domain or host.endswith("." + domain) for domain in candidates):
            return platform
    return "website"


def normalise_social_url(value):
    raw = str(value or "").strip()[:500]
    if not raw:
        return ""
    if not re.match(r"^https?://", raw, flags=re.I):
        raw = "https://" + raw
    try:
        parsed = urlparse(raw)
        hostname = parsed.hostname
        _port = parsed.port  # Force validation of malformed ports.
    except ValueError:
        return ""
    if parsed.scheme.lower() not in {"https", "http"} or not hostname or parsed.username or parsed.password:
        return ""
    if "." not in hostname and hostname not in {"localhost", "127.0.0.1"}:
        return ""
    if parsed.scheme.lower() != "https" and hostname not in {"localhost", "127.0.0.1"}:
        return ""
    return raw


def social_links_with_icons(items):
    output = []
    for item in items if isinstance(items, list) else []:
        url = normalise_social_url(item.get("url", ""))
        if not url:
            continue
        platform = social_platform(url)
        label = str(item.get("label") or platform.title())[:60]
        output.append({"label": label, "url": url, "platform": platform, "icon_url": url_for("static", filename=f"image/social/{platform}.svg")})
    return output


def load_page_data(page, route_values):
    page_id = page["id"]
    user = current_user()
    data = {
        "categories": get_categories_tree(),
        "nav_items": get_nav_items("header"),
        "footer_sections": get_footer_sections(),
        "site_name": get_setting("site_name", "TOTTHO"),
        "tagline": get_setting("site_tagline", "জানুন, পড়ুন, শেয়ার করুন"),
        "articles": [], "videos": [], "categories_flat": get_db().execute("SELECT * FROM categories WHERE is_active=1 ORDER BY sort_order,name").fetchall(),
        "user": user,
        "main_categories": [dict(r) for r in get_db().execute("SELECT id,name,slug FROM categories WHERE parent_id IS NULL AND is_active=1 ORDER BY sort_order,name").fetchall()],
        "footer_social_links": social_links_with_icons(get_setting("footer_social_links", [])),
        "copyright_text": get_setting("copyright_text", "© 2026 TOTTHO তথ্য। সর্বস্বত্ব সংরক্ষিত।"),
        "current_language": request.cookies.get("tottho_language", "bn") if request.cookies.get("tottho_language", "bn") in {"bn", "en"} else "bn",
        "site_banner_url": media_url(get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (get_setting("site_banner_media_id", None),)).fetchone()["storage_key"]) if get_setting("site_banner_media_id", None) and get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (get_setting("site_banner_media_id", None),)).fetchone() else "",
        "site_logo_url": media_url(get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (get_setting("site_logo_media_id", None),)).fetchone()["storage_key"]) if get_setting("site_logo_media_id", None) and get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (get_setting("site_logo_media_id", None),)).fetchone() else url_for("static", filename="image/logo-horizontal.png"),
        "admin_bootstrap": bool(getattr(g, "bootstrap_admin", False)),
    }
    if page_id == 1:
        bset = get_db().execute("SELECT * FROM banner_settings WHERE id=1").fetchone()
        mode = bset["selection_mode"] if bset else "latest3"
        if mode == "most_viewed3":
            data["banners"] = query_articles(3, "popular")
        elif mode == "manual":
            rows = get_db().execute(
                "SELECT a.*,p.display_name,p.username,(SELECT m.storage_key FROM content_media cm JOIN media_assets m ON m.id=cm.media_id WHERE cm.entity_type='article' AND cm.entity_id=a.id AND cm.usage_role='cover' LIMIT 1) AS cover_key FROM banner_items bi JOIN articles a ON a.id=bi.article_id JOIN user_profiles p ON p.user_id=a.author_id WHERE bi.is_active=1 AND a.status='published' ORDER BY bi.position LIMIT 3"
            ).fetchall()
            data["banners"] = []
            for row in rows:
                item = dict(row); item["cover_url"] = media_url(item.get("cover_key")); item["url"] = url_for("page_8", slug=item["slug"]); data["banners"].append(item)
        else:
            data["banners"] = query_articles(3, "newest")
        data["banner_settings"] = dict(bset) if bset else {"slide_interval_ms": 5000, "autoplay": 1}
        data["articles"] = query_articles(12, "newest")
        data["popular_articles"] = query_articles(6, "popular")
        data["videos"] = query_videos(6)
        data["homepage_sections"] = []
        for section_row in get_db().execute("SELECT * FROM homepage_sections WHERE is_visible=1 ORDER BY position,id").fetchall():
            section = dict(section_row)
            try:
                section["config"] = json.loads(section.get("config_json") or "{}")
            except json.JSONDecodeError:
                section["config"] = {}
            source = section["config"].get("source") or ("videos" if section["section_type"] == "videos" else "popular" if section["section_type"] == "popular" else "newest")
            category_id = section["config"].get("category_id")
            limit = 8
            if source == "videos":
                section["items"] = query_videos(limit)
                section["view_all_url"] = section["config"].get("view_all_url") or "/videos"
                section["section_type"] = "videos"
            elif source == "category" and category_id:
                cat = get_db().execute("SELECT slug FROM categories WHERE id=? AND is_active=1", (category_id,)).fetchone()
                section["items"] = query_articles(limit, "newest", category_id=category_id) if cat else []
                section["view_all_url"] = section["config"].get("view_all_url") or (url_for("page_3", slug=cat["slug"]) if cat else "/topics")
                section["section_type"] = "articles"
            else:
                order = "popular" if source == "popular" else "newest"
                section["items"] = query_articles(limit, order)
                section["view_all_url"] = section["config"].get("view_all_url") or ("/popular" if source == "popular" else "/free")
                section["section_type"] = source
            section["source"] = source
            section["title"] = section["config"].get("title") or section["section_key"].replace("-", " ").title()
            data["homepage_sections"].append(section)
    elif page_id == 2:
        data["topics"] = data["categories"]
    elif page_id == 3:
        cat = get_db().execute("SELECT * FROM categories WHERE slug=? AND is_active=1", (route_values.get("slug"),)).fetchone()
        if not cat:
            abort(404)
        data["category"] = dict(cat)
        data["articles"] = query_articles(8, "newest", category_id=cat["id"])
        data["subcategories"] = [dict(r) for r in get_db().execute("SELECT * FROM categories WHERE parent_id=? AND is_active=1 ORDER BY sort_order,name", (cat["id"],)).fetchall()]
    elif page_id == 4:
        q = request.args.get("q", "").strip()[:120]
        data["query"] = q
        data["articles"] = query_articles(8, "newest", q=q) if q else []
        data["videos"] = query_videos(8, q=q) if q else []
        data["result_count"] = len(data["articles"]) + len(data["videos"])
    elif page_id == 5:
        data["articles"] = query_articles(8, "popular")
    elif page_id == 6:
        data["articles"] = query_articles(8, "newest")
    elif page_id == 7:
        data["videos"] = query_videos(8)
    elif page_id == 8:
        article = get_article(route_values.get("slug", ""))
        if not article:
            abort(404)
        data["article"] = article
        language = data["current_language"]
        if language in {"bn", "en"}:
            from .translation_service import translate_fields
            translatable = {"title": article.get("title", ""), "excerpt": article.get("excerpt", "")}
            for index, block in enumerate(article.get("blocks", [])):
                if block.get("type") == "rich_html":
                    translatable[f"block_{index}_html"] = block.get("html", "")
                else:
                    for field in ("text", "caption", "alt"):
                        if block.get(field): translatable[f"block_{index}_{field}"] = str(block[field])
            translated = translate_fields("article", article["id"], translatable, language)
            article["title"] = translated.get("title", article["title"])
            article["excerpt"] = translated.get("excerpt", article["excerpt"])
            for index, block in enumerate(article.get("blocks", [])):
                if block.get("type") == "rich_html": block["html"] = sanitize_rich_html(translated.get(f"block_{index}_html", block.get("html", "")))
                else:
                    for field in ("text", "caption", "alt"):
                        key = f"block_{index}_{field}"
                        if key in translated: block[field] = translated[key]
        policy = get_setting("article_access_policy", "login_required")
        data["access_required"] = policy == "login_required" and not user
        data["comments"] = [dict(r) for r in get_db().execute(
            "SELECT c.*,p.display_name,p.username FROM comments c JOIN user_profiles p ON p.user_id=c.user_id WHERE c.article_id=? AND c.status='visible' ORDER BY c.created_at DESC LIMIT 40", (article["id"],)
        ).fetchall()] if not data["access_required"] else []
        data["related_articles"] = query_articles(6, "popular") if not data["access_required"] else []
        if not data["access_required"]:
            get_db().execute("UPDATE articles SET view_count=view_count+1 WHERE id=?", (article["id"],))
            log_event("article_view", "article", article["id"], user["id"] if user else None, request.cookies.get("tottho_visitor"))
            if user:
                get_db().execute(
                    "INSERT INTO reading_history(user_id,article_id,last_read_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id,article_id) DO UPDATE SET last_read_at=CURRENT_TIMESTAMP",
                    (user["id"], article["id"]),
                )
    elif page_id == 9:
        row = get_db().execute("SELECT v.*,p.display_name,p.username FROM videos v JOIN user_profiles p ON p.user_id=v.author_id WHERE v.slug=? AND v.status='published'", (route_values.get("slug", ""),)).fetchone()
        if not row:
            abort(404)
        data["video"] = video_card(row)
        language = data["current_language"]
        if language in {"bn", "en"}:
            from .translation_service import translate_fields
            translated = translate_fields("video", data["video"]["id"], {"title": data["video"].get("title", ""), "description": data["video"].get("description", "")}, language)
            data["video"]["title"] = translated.get("title", data["video"].get("title", ""))
            data["video"]["description"] = translated.get("description", data["video"].get("description", ""))
        data["video"]["embed_url"] = safe_video_embed(data["video"]["source_url"])
        get_db().execute("UPDATE videos SET view_count=view_count+1 WHERE id=?", (row["id"],))
        log_event("video_view", "video", row["id"], user["id"] if user else None, request.cookies.get("tottho_visitor"))
    elif page_id in (10, 11, 12):
        username = route_values.get("username")
        profile = get_db().execute("SELECT p.*,u.id AS user_id FROM user_profiles p JOIN users u ON u.id=p.user_id WHERE p.username=? AND u.status='active' AND NOT EXISTS (SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=u.id AND r.name='admin')", (username,)).fetchone()
        if not profile:
            abort(404)
        data["creator"] = dict(profile)
        data["creator"]["avatar_url"] = media_url(get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (profile["avatar_media_id"],)).fetchone()["storage_key"]) if profile["avatar_media_id"] and get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (profile["avatar_media_id"],)).fetchone() else ""
        data["creator"]["cover_url"] = media_url(get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (profile["cover_media_id"],)).fetchone()["storage_key"]) if profile["cover_media_id"] and get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (profile["cover_media_id"],)).fetchone() else ""
        data["articles"] = query_articles(8, "newest", author_id=profile["user_id"]) if page_id in (10, 11) else []
        data["videos"] = query_videos(8, author_id=profile["user_id"]) if page_id in (10, 12) else []
        data["is_following"] = bool(user and get_db().execute("SELECT 1 FROM creator_follows WHERE follower_user_id=? AND creator_user_id=?", (user["id"], profile["user_id"])).fetchone())
    elif 19 <= page_id <= 25:
        static_slug = {19: "about", 21: "privacy", 22: "terms", 23: "community-guidelines", 25: "help"}.get(page_id)
        if static_slug:
            row = get_db().execute("SELECT * FROM static_pages WHERE slug=? AND status='published'", (static_slug,)).fetchone()
            data["static_page"] = dict(row) if row else None
            data["static_body"] = []
            if row:
                try:
                    data["static_body"] = json.loads(row["body_blocks_json"] or "[]")
                except json.JSONDecodeError:
                    data["static_body"] = []
        elif page_id == 24:
            data["is_not_found_page"] = True
    elif 26 <= page_id <= 38:
        if user:
            data["profile"] = current_profile(user["id"])
            avatar_row = get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (user.get("avatar_media_id"),)).fetchone() if user.get("avatar_media_id") else None
            cover_row = get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (user.get("cover_media_id"),)).fetchone() if user.get("cover_media_id") else None
            data["creator_avatar_url"] = media_url(avatar_row["storage_key"]) if avatar_row else ""
            data["creator_cover_url"] = media_url(cover_row["storage_key"]) if cover_row else ""
            data["history"] = [dict(r) for r in get_db().execute(
                "SELECT a.*,rh.last_read_at,p.display_name,p.username FROM reading_history rh JOIN articles a ON a.id=rh.article_id JOIN user_profiles p ON p.user_id=a.author_id WHERE rh.user_id=? ORDER BY rh.last_read_at DESC LIMIT 50", (user["id"],)
            ).fetchall()]
            saved_rows = get_db().execute(
                "SELECT a.*,p.display_name,p.username, (SELECT c.name FROM article_categories ac JOIN categories c ON c.id=ac.category_id WHERE ac.article_id=a.id AND ac.is_primary=1 LIMIT 1) AS category_name, (SELECT m.storage_key FROM content_media cm JOIN media_assets m ON m.id=cm.media_id WHERE cm.entity_type='article' AND cm.entity_id=a.id AND cm.usage_role='cover' ORDER BY cm.id DESC LIMIT 1) AS cover_key FROM saved_articles s JOIN articles a ON a.id=s.article_id JOIN user_profiles p ON p.user_id=a.author_id WHERE s.user_id=? ORDER BY s.created_at DESC", (user["id"],)
            ).fetchall()
            data["saved"] = []
            for saved_row in saved_rows:
                item = dict(saved_row)
                item["cover_url"] = media_url(item.get("cover_key"))
                item["url"] = url_for("page_8", slug=item["slug"])
                item["creator_url"] = url_for("page_10", username=item.get("username") or "tottho-editorial")
                data["saved"].append(item)
            data["creator_stats"] = {
                "articles": get_db().execute("SELECT COUNT(*) FROM articles WHERE author_id=? AND status='published'", (user["id"],)).fetchone()[0],
                "views": get_db().execute("SELECT COALESCE(SUM(view_count),0) FROM articles WHERE author_id=?", (user["id"],)).fetchone()[0],
                "videos": get_db().execute("SELECT COUNT(*) FROM videos WHERE author_id=? AND status='published'", (user["id"],)).fetchone()[0],
            }
            data["comments"] = [dict(r) for r in get_db().execute("SELECT c.*,a.title,a.slug FROM comments c JOIN articles a ON a.id=c.article_id WHERE c.user_id=? ORDER BY c.created_at DESC", (user["id"],)).fetchall()]
            data["ratings"] = [dict(r) for r in get_db().execute("SELECT r.*,a.title,a.slug FROM ratings r JOIN articles a ON a.id=r.article_id WHERE r.user_id=? ORDER BY r.updated_at DESC", (user["id"],)).fetchall()]
            data["notifications"] = [dict(r) for r in get_db().execute("SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 50", (user["id"],)).fetchall()]
        else:
            data["profile"] = None
    elif 39 <= page_id <= 46 or page_id in (57, 59):
        if user:
            data["my_articles"] = query_articles(100, "newest", author_id=user["id"], status="published")
            data["my_drafts"] = [dict(r) for r in get_db().execute("SELECT * FROM articles WHERE author_id=? AND status IN ('draft','pending','rejected') ORDER BY updated_at DESC", (user["id"],)).fetchall()]
            data["my_videos"] = query_videos(100, author_id=user["id"])
            data["creator_stats"] = {
                "articles": get_db().execute("SELECT COUNT(*) FROM articles WHERE author_id=?", (user["id"],)).fetchone()[0],
                "views": get_db().execute("SELECT COALESCE(SUM(view_count),0) FROM articles WHERE author_id=?", (user["id"],)).fetchone()[0] + get_db().execute("SELECT COALESCE(SUM(view_count),0) FROM videos WHERE author_id=?", (user["id"],)).fetchone()[0],
                "videos": get_db().execute("SELECT COUNT(*) FROM videos WHERE author_id=?", (user["id"],)).fetchone()[0],
            }
            data["creator_cover_url"] = media_url(get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (user.get("cover_media_id"),)).fetchone()["storage_key"]) if user.get("cover_media_id") and get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (user.get("cover_media_id"),)).fetchone() else ""
            data["creator_avatar_url"] = media_url(get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (user.get("avatar_media_id"),)).fetchone()["storage_key"]) if user.get("avatar_media_id") and get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (user.get("avatar_media_id"),)).fetchone() else ""
            data["categories_flat"] = get_db().execute("SELECT * FROM categories WHERE is_active=1 ORDER BY sort_order,name").fetchall()
        if page_id in (40, 57):
            article_id = request.args.get("article_id", type=int)
            data["edit_article"] = None
            if article_id:
                row = get_db().execute("SELECT * FROM articles WHERE id=?", (article_id,)).fetchone()
                if row and user and (row["author_id"] == user["id"] or set(user["roles"]).intersection({"admin", "staff"})) :
                    blocks = get_db().execute("SELECT block_type,payload_json FROM article_blocks WHERE article_id=? ORDER BY position", (article_id,)).fetchall()
                    html_value = ""
                    if blocks:
                        try:
                            html_value = json.loads(blocks[0]["payload_json"]).get("html", "")
                        except Exception:
                            html_value = ""
                    cover = get_db().execute("SELECT cm.media_id,m.storage_key FROM content_media cm JOIN media_assets m ON m.id=cm.media_id WHERE cm.entity_type='article' AND cm.entity_id=? AND cm.usage_role='cover' ORDER BY cm.id DESC LIMIT 1", (article_id,)).fetchone()
                    primary_category = get_db().execute("SELECT category_id FROM article_categories WHERE article_id=? AND is_primary=1 LIMIT 1", (article_id,)).fetchone()
                    data["edit_article"] = {**dict(row), "body_html": html_value, "category_id": primary_category["category_id"] if primary_category else "", "cover_media_id": cover["media_id"] if cover else "", "cover_url": media_url(cover["storage_key"]) if cover else ""}
    elif page_id >= 47:
        data.update(load_admin_page_data(page_id, user))
        if page_id == 53:
            user_id = route_values.get("user_id")
            target = get_db().execute("SELECT u.id,u.email,u.status,u.created_at,p.display_name,p.username,p.bio,p.avatar_media_id,p.cover_media_id,(SELECT r.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=u.id ORDER BY CASE r.name WHEN 'admin' THEN 1 WHEN 'moderator' THEN 2 WHEN 'creator' THEN 3 ELSE 4 END LIMIT 1) AS role FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id=?", (user_id,)).fetchone()
            if not target:
                abort(404)
            data["target_user"] = dict(target)
            avatar_row = get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (target["avatar_media_id"],)).fetchone() if target["avatar_media_id"] else None
            cover_row = get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (target["cover_media_id"],)).fetchone() if target["cover_media_id"] else None
            data["target_user"]["avatar_url"] = media_url(avatar_row["storage_key"]) if avatar_row else ""
            data["target_user"]["cover_url"] = media_url(cover_row["storage_key"]) if cover_row else ""
        if page_id == 64:
            category_id = request.args.get("category_id", type=int)
            data["edit_category"] = dict(get_db().execute("SELECT * FROM categories WHERE id=?", (category_id,)).fetchone()) if category_id and get_db().execute("SELECT 1 FROM categories WHERE id=?", (category_id,)).fetchone() else None
    return data



def runtime_public_config():
    from .admin_features import runtime_public_config as _runtime_public_config
    return _runtime_public_config()

def load_admin_page_data(page_id, user):
    db = get_db()
    data = {}
    # Staff receives only the records required by their assigned page, never the
    # full Admin data bundle (users, secrets, audit logs, security settings, etc.).
    if user and "staff" in user.get("roles", []):
        if page_id == 52:
            data["admin_users"] = [dict(r) for r in db.execute("SELECT u.id,u.email,u.status,u.created_at,p.display_name,p.username,p.bio,(SELECT r.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=u.id ORDER BY CASE r.name WHEN 'admin' THEN 1 WHEN 'moderator' THEN 2 WHEN 'creator' THEN 3 ELSE 4 END LIMIT 1) AS role FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id<>? ORDER BY u.created_at DESC LIMIT 500", (user["id"],)).fetchall()]
        elif page_id == 56:
            data["admin_articles"] = [dict(r) for r in db.execute("SELECT a.*,p.display_name,p.username FROM articles a JOIN user_profiles p ON p.user_id=a.author_id ORDER BY a.created_at DESC LIMIT 100").fetchall()]
        elif page_id == 58:
            data["admin_videos"] = [dict(r) for r in db.execute("SELECT v.*,p.display_name,p.username FROM videos v JOIN user_profiles p ON p.user_id=v.author_id ORDER BY v.created_at DESC LIMIT 100").fetchall()]
        elif page_id == 60:
            data["admin_comments"] = [dict(r) for r in db.execute("SELECT c.*,p.display_name,a.title FROM comments c JOIN user_profiles p ON p.user_id=c.user_id JOIN articles a ON a.id=c.article_id ORDER BY c.created_at DESC LIMIT 100").fetchall()]
            data["moderation_comments"] = data["admin_comments"]
        elif page_id in (61, 62):
            data["admin_reports"] = [dict(r) for r in db.execute("SELECT * FROM reports ORDER BY created_at DESC LIMIT 100").fetchall()]
        elif page_id == 63:
            data["admin_categories"] = [dict(r) for r in db.execute("SELECT c.*,p.name AS parent_name FROM categories c LEFT JOIN categories p ON p.id=c.parent_id ORDER BY c.sort_order,c.name").fetchall()]
        elif page_id == 65:
            data["tags"] = [dict(r) for r in db.execute("SELECT * FROM tags ORDER BY name").fetchall()]
        elif page_id == 66:
            row = db.execute("SELECT * FROM banner_settings WHERE id=1").fetchone()
            data["banner_settings"] = dict(row) if row else {"selection_mode":"latest3","slide_interval_ms":5000,"autoplay":1,"is_enabled":1,"transition":"slide"}
            data["admin_articles"] = [dict(r) for r in db.execute("SELECT a.*,p.display_name,p.username FROM articles a JOIN user_profiles p ON p.user_id=a.author_id WHERE a.status='published' ORDER BY a.created_at DESC LIMIT 100").fetchall()]
        elif page_id == 67:
            data["admin_categories"] = [dict(r) for r in db.execute("SELECT c.*,p.name AS parent_name FROM categories c LEFT JOIN categories p ON p.id=c.parent_id ORDER BY c.sort_order,c.name").fetchall()]
            for row in db.execute("SELECT * FROM homepage_sections ORDER BY position,id").fetchall():
                item = dict(row)
                try: item["config"] = json.loads(item.get("config_json") or "{}")
                except json.JSONDecodeError: item["config"] = {}
                item["title"] = item["config"].get("title") or item["section_key"].replace("-", " ").title()
                item["source"] = item["config"].get("source") or ("videos" if item.get("section_type") == "videos" else "popular" if item.get("section_type") == "popular" else "newest")
                data.setdefault("homepage_sections", []).append(item)
        elif page_id == 68:
            data["nav_items"] = get_nav_items("header")
        elif page_id == 69:
            data["footer_sections"] = get_footer_sections()
        elif page_id == 70:
            data["static_pages"] = []
            for row in db.execute("SELECT * FROM static_pages ORDER BY slug").fetchall():
                item = dict(row)
                try: blocks = json.loads(item.get("body_blocks_json") or "[]")
                except json.JSONDecodeError: blocks = []
                item["body_text"] = "\n\n".join(str(block.get("text", "")) for block in blocks if block.get("type") == "paragraph")
                data["static_pages"].append(item)
        elif page_id == 71:
            data["admin_media"] = [dict(r) for r in db.execute("SELECT * FROM media_assets ORDER BY created_at DESC LIMIT 100").fetchall()]
        elif page_id == 90:
            data["blocked_account_emails"] = [dict(r) for r in db.execute("SELECT email,status,reason,deleted_at,updated_at FROM blocked_account_emails ORDER BY deleted_at DESC LIMIT 500").fetchall()]
        elif page_id == 91:
            data["contact_messages"] = []
            for contact in db.execute("SELECT * FROM contact_messages ORDER BY created_at DESC LIMIT 300").fetchall():
                item = dict(contact)
                item["replies"] = [dict(reply) for reply in db.execute("SELECT id,body,email_status,created_at FROM contact_replies WHERE message_id=? ORDER BY created_at", (contact["id"],)).fetchall()]
                data["contact_messages"].append(item)
        elif page_id == 92:
            data["main_categories"] = [dict(r) for r in db.execute("SELECT id,name,slug FROM categories WHERE parent_id IS NULL ORDER BY sort_order,name").fetchall()]
            data["admin_subcategories"] = [dict(r) for r in db.execute("SELECT child.*,parent.name AS parent_name FROM categories child JOIN categories parent ON parent.id=child.parent_id ORDER BY parent.name,child.sort_order,child.name").fetchall()]
        return data
    data["stats"] = {
        "users": db.execute("SELECT COUNT(*) FROM users WHERE status='active'").fetchone()[0],
        "articles": db.execute("SELECT COUNT(*) FROM articles").fetchone()[0],
        "published": db.execute("SELECT COUNT(*) FROM articles WHERE status='published'").fetchone()[0],
        "views": db.execute("SELECT COALESCE(SUM(view_count),0) FROM articles").fetchone()[0],
        "videos": db.execute("SELECT COUNT(*) FROM videos").fetchone()[0],
        "comments": db.execute("SELECT COUNT(*) FROM comments").fetchone()[0],
    }
    data["admin_users"] = [dict(r) for r in db.execute("SELECT u.id,u.email,u.status,u.created_at,p.display_name,p.username,p.bio,(SELECT r.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=u.id ORDER BY CASE r.name WHEN 'admin' THEN 1 WHEN 'moderator' THEN 2 WHEN 'creator' THEN 3 ELSE 4 END LIMIT 1) AS role FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id<>? ORDER BY u.created_at DESC LIMIT 500", (user["id"] if user else -1,)).fetchall()]
    data["admin_articles"] = [dict(r) for r in db.execute("SELECT a.*,p.display_name,p.username FROM articles a JOIN user_profiles p ON p.user_id=a.author_id ORDER BY a.created_at DESC LIMIT 100").fetchall()]
    data["admin_videos"] = [dict(r) for r in db.execute("SELECT v.*,p.display_name,p.username FROM videos v JOIN user_profiles p ON p.user_id=v.author_id ORDER BY v.created_at DESC LIMIT 100").fetchall()]
    data["admin_categories"] = [dict(r) for r in db.execute("SELECT c.*,p.name AS parent_name FROM categories c LEFT JOIN categories p ON p.id=c.parent_id ORDER BY c.sort_order,c.name").fetchall()]
    data["admin_comments"] = [dict(r) for r in db.execute("SELECT c.*,p.display_name,a.title FROM comments c JOIN user_profiles p ON p.user_id=c.user_id JOIN articles a ON a.id=c.article_id ORDER BY c.created_at DESC LIMIT 100").fetchall()]
    data["admin_reports"] = [dict(r) for r in db.execute("SELECT * FROM reports ORDER BY created_at DESC LIMIT 100").fetchall()]
    data["admin_media"] = [dict(r) for r in db.execute("SELECT * FROM media_assets ORDER BY created_at DESC LIMIT 100").fetchall()]
    data["audit_logs"] = [dict(r) for r in db.execute("SELECT l.*,p.display_name FROM audit_logs l LEFT JOIN user_profiles p ON p.user_id=l.actor_id ORDER BY l.created_at DESC LIMIT 100").fetchall()]
    data["tags"] = [dict(r) for r in db.execute("SELECT * FROM tags ORDER BY name").fetchall()]
    data["roles"] = [dict(r) for r in db.execute("SELECT * FROM roles ORDER BY name").fetchall()]
    data["permissions"] = [dict(r) for r in db.execute("SELECT * FROM permissions ORDER BY code").fetchall()]
    data["homepage_sections"] = []
    for section_row in db.execute("SELECT * FROM homepage_sections ORDER BY position,id").fetchall():
        section = dict(section_row)
        try:
            section["config"] = json.loads(section.get("config_json") or "{}")
        except json.JSONDecodeError:
            section["config"] = {}
        section["title"] = section["config"].get("title") or section["section_key"].replace("-", " ").title()
        section["source"] = section["config"].get("source") or ("videos" if section.get("section_type") == "videos" else "popular" if section.get("section_type") == "popular" else "newest")
        data["homepage_sections"].append(section)
    data["banner_settings"] = dict(db.execute("SELECT * FROM banner_settings WHERE id=1").fetchone())
    data["manual_banners"] = [dict(r) for r in db.execute("SELECT bi.*,a.title,a.slug FROM banner_items bi JOIN articles a ON a.id=bi.article_id ORDER BY bi.position").fetchall()]
    data["nav_items"] = get_nav_items("header")
    data["footer_sections"] = get_footer_sections()
    data["static_pages"] = []
    for static_row in db.execute("SELECT * FROM static_pages ORDER BY slug").fetchall():
        static_item = dict(static_row)
        try:
            static_blocks = json.loads(static_item.get("body_blocks_json") or "[]")
        except json.JSONDecodeError:
            static_blocks = []
        static_item["body_text"] = "\n\n".join(str(block.get("text", "")) for block in static_blocks if block.get("type") == "paragraph")
        data["static_pages"].append(static_item)
    data["seo_items"] = [dict(r) for r in db.execute("SELECT * FROM seo_metadata ORDER BY id DESC LIMIT 100").fetchall()]
    data["runtime_config"] = runtime_public_config()
    data["site_logo_media_id"] = get_setting("site_logo_media_id", None)
    data["site_banner_media_id"] = get_setting("site_banner_media_id", None)
    logo_row = db.execute("SELECT storage_key FROM media_assets WHERE id=?", (data["site_logo_media_id"],)).fetchone() if data["site_logo_media_id"] else None
    banner_row = db.execute("SELECT storage_key FROM media_assets WHERE id=?", (data["site_banner_media_id"],)).fetchone() if data["site_banner_media_id"] else None
    data["site_logo_url"] = media_url(logo_row["storage_key"]) if logo_row else url_for("static", filename="image/logo-horizontal.png")
    data["site_banner_url"] = media_url(banner_row["storage_key"]) if banner_row else ""
    data["copyright_text"] = get_setting("copyright_text", "© 2026 TOTTHO তথ্য। সর্বস্বত্ব সংরক্ষিত।")
    if user:
        owner = db.execute(
            "SELECT u.id,u.email,p.display_name,p.username,p.bio,p.avatar_media_id,p.cover_media_id "
            "FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id=?", (user["id"],)
        ).fetchone()
        data["admin_account"] = dict(owner) if owner else {}
    else:
        data["admin_account"] = {}
    data["admin_bootstrap"] = bool(getattr(g, "bootstrap_admin", False))
    data["integration_status"] = {
        "smtp": bool(current_app.config.get("SMTP_HOST")),
        "google_oauth": bool(current_app.config.get("GOOGLE_CLIENT_ID")),
        "dev_mode": current_app.config.get("DEV_SHOW_OTP", False),
    }
    if page_id in (48, 49, 50, 51):
        data["metric_events"] = [dict(r) for r in db.execute("SELECT event_type,COUNT(*) AS total FROM analytics_events GROUP BY event_type ORDER BY total DESC").fetchall()]
    if page_id == 50:
        data["search_queries"] = [dict(r) for r in db.execute("SELECT * FROM search_queries ORDER BY searched_at DESC LIMIT 100").fetchall()]
    if page_id == 60:
        data["moderation_comments"] = data["admin_comments"]
    if page_id == 84 or page_id == 89:
        data["audit_logs"] = data["audit_logs"]
    if page_id == 78:
        data["smtp_config"] = {k: current_app.config.get(k) for k in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_FROM", "SMTP_USE_TLS")}
    if page_id == 82:
        data["settings"] = {key: get_setting(key, default) for key, default in {
            "site_name": "TOTTHO", "site_tagline": "জানুন, পড়ুন, শেয়ার করুন",
            "article_access_policy": "login_required", "allow_user_publish": True,
            "maintenance_mode": False,
            "copyright_text": get_setting("copyright_text", "© 2026 TOTTHO তথ্য। সর্বস্বত্ব সংরক্ষিত।"),
        }.items()}
    if page_id == 88:
        from .security import configured_owner_email
        data["admin_owner_email"] = configured_owner_email()
        data["admin_security_factors"] = [dict(r) for r in db.execute("SELECT id,label,created_at FROM admin_security_factors WHERE user_id=? ORDER BY id", (user["id"],)).fetchall()] if user else []
    if page_id == 90:
        data["blocked_account_emails"] = [dict(r) for r in db.execute("SELECT email,status,reason,deleted_at,updated_at FROM blocked_account_emails ORDER BY deleted_at DESC LIMIT 500").fetchall()]
    if page_id == 91:
        data["contact_messages"] = []
        for contact in db.execute("SELECT * FROM contact_messages ORDER BY created_at DESC LIMIT 300").fetchall():
            item = dict(contact)
            item["replies"] = [dict(reply) for reply in db.execute("SELECT id,body,email_status,created_at FROM contact_replies WHERE message_id=? ORDER BY created_at", (contact["id"],)).fetchall()]
            data["contact_messages"].append(item)
    if page_id == 92:
        data["main_categories"] = [dict(r) for r in db.execute("SELECT id,name,slug FROM categories WHERE parent_id IS NULL ORDER BY sort_order,name").fetchall()]
        data["admin_subcategories"] = [dict(r) for r in db.execute("SELECT child.*,parent.name AS parent_name FROM categories child JOIN categories parent ON parent.id=child.parent_id ORDER BY parent.name,child.sort_order,child.name").fetchall()]
    if page_id == 93:
        from .page_registry import PAGE_BY_ID
        from .security import STAFF_ALLOWED_PAGE_IDS
        data["staff_assignable_pages"] = [{"id": pid, "bn": PAGE_BY_ID[pid]["bn"], "en": PAGE_BY_ID[pid]["en"]} for pid in sorted(STAFF_ALLOWED_PAGE_IDS) if pid in PAGE_BY_ID]
        data["staff_users"] = []
        for staff in db.execute("SELECT u.id,u.email,u.status,p.display_name FROM users u JOIN user_roles ur ON ur.user_id=u.id JOIN roles r ON r.id=ur.role_id LEFT JOIN user_profiles p ON p.user_id=u.id WHERE r.name='staff' ORDER BY u.created_at DESC").fetchall():
            item = dict(staff)
            item["page_ids"] = [int(x[0]) for x in db.execute("SELECT page_id FROM staff_page_access WHERE user_id=? ORDER BY page_id", (staff["id"],)).fetchall()]
            data["staff_users"].append(item)
        from .security import STAFF_ALLOWED_PAGE_IDS
        data["staff_assignable_pages"] = [dict(PAGE_BY_ID[pid]) for pid in sorted(STAFF_ALLOWED_PAGE_IDS) if pid in PAGE_BY_ID]
    return data


def render_page(page_id, **route_values):
    page = PAGE_BY_ID[page_id]
    user = current_user()
    if page["group"] in ("user", "creator", "admin") and not user and not getattr(g, "bootstrap_admin", False):
        return redirect(url_for("page_13", next=request.full_path))
    if page["group"] == "creator" and user and not set(user["roles"]).intersection({"creator", "admin"}):
        abort(403)
    if page["group"] == "admin":
        from .security import is_owner_admin
        if not (getattr(g, "bootstrap_admin", False) or is_owner_admin(user)):
            abort(403)
    page = dict(page)
    if page["group"] == "admin":
        page["path"] = page["path"].replace("/admin", current_app.config["ADMIN_BASE_PATH"], 1)
    data = load_page_data(page, route_values)
    page_map = []
    for item in PAGES:
        clone = dict(item)
        if clone["group"] == "admin": clone["path"] = clone["path"].replace("/admin", current_app.config["ADMIN_BASE_PATH"], 1)
        page_map.append(clone)
    return render_template(
        "page.html", page=page, data=data, pages=PAGES, csrf_token=csrf_value(),
        current_user=user, active_path=request.path, page_map=page_map,
        admin_base_path=current_app.config["ADMIN_BASE_PATH"],
    )


# ---------------------------------------------------------------------------
# Page templates: all 89 routes are registered from the canonical page map.
# ---------------------------------------------------------------------------

def register_page_routes(app):
    def make_view(page_id):
        def view(**kwargs):
            return render_page(page_id, **kwargs)
        view.__name__ = f"page_{page_id}_view"
        return view

    for original_page in PAGES:
        page = dict(original_page)
        if page["group"] == "admin": page["path"] = page["path"].replace("/admin", app.config["ADMIN_BASE_PATH"], 1)
        app.add_url_rule(
            page["path"], endpoint=f"page_{page['id']}",
            view_func=make_view(page["id"]), methods=["GET"],
        )

    @app.get("/staff")
    def staff_home():
        user = current_user()
        if not user:
            return redirect(url_for("page_13", next="/staff"))
        if "staff" not in user.get("roles", []):
            abort(403)
        allowed = staff_pages(user["id"])
        staff_map = []
        for page_id in allowed:
            source = PAGE_BY_ID.get(page_id)
            if source and source["group"] == "admin":
                clone = dict(source); clone["path"] = f"/staff/page/{page_id}"; staff_map.append(clone)
        staff_page = {"id": 1000, "bn": "নির্ধারিত কাজের ড্যাশবোর্ড", "en": "Staff Workspace", "group": "admin", "path": "/staff"}
        data = {"site_logo_url": url_for("static", filename="image/logo-horizontal.png")}
        return render_template("staff_dashboard.html", page=staff_page, data=data, pages=staff_map,
            page_map=staff_map, current_user=user, active_path=request.path, csrf_token=csrf_value(), admin_base_path="", staff_access_pages=allowed)

    @app.get("/staff/page/<int:page_id>")
    def staff_page_view(page_id):
        user = current_user()
        if not user:
            return redirect(url_for("page_13", next=request.full_path))
        if "staff" not in user.get("roles", []) or page_id not in STAFF_ALLOWED_PAGE_IDS or not staff_has_page(user["id"], page_id):
            abort(404)
        source = PAGE_BY_ID.get(page_id)
        if not source or source["group"] != "admin":
            abort(404)
        page = dict(source); page["path"] = f"/staff/page/{page_id}"
        route_values = {"user_id": request.args.get("user_id", type=int)}
        data = load_page_data(page, route_values)
        data.update(load_admin_page_data(page_id, user))
        data["staff_access_pages"] = staff_pages(user["id"])
        if page_id == 53:
            target_id = request.args.get("user_id", type=int)
            target = get_db().execute("SELECT u.id,u.email,u.status,u.created_at,p.display_name,p.username,p.bio,p.avatar_media_id,p.cover_media_id,(SELECT r.name FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=u.id ORDER BY CASE r.name WHEN 'admin' THEN 1 WHEN 'moderator' THEN 2 WHEN 'creator' THEN 3 ELSE 4 END LIMIT 1) AS role FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id=?", (target_id,)).fetchone() if target_id else None
            if not target:
                abort(404)
            data["target_user"] = dict(target)
            avatar_row = get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (target["avatar_media_id"],)).fetchone() if target["avatar_media_id"] else None
            cover_row = get_db().execute("SELECT storage_key FROM media_assets WHERE id=?", (target["cover_media_id"],)).fetchone() if target["cover_media_id"] else None
            data["target_user"]["avatar_url"] = media_url(avatar_row["storage_key"]) if avatar_row else ""
            data["target_user"]["cover_url"] = media_url(cover_row["storage_key"]) if cover_row else ""
        if not data.get("site_logo_url"):
            data["site_logo_url"] = url_for("static", filename="image/logo-horizontal.png")
        staff_map = []
        for assigned_id in staff_pages(user["id"]):
            assigned = PAGE_BY_ID.get(assigned_id)
            if assigned and assigned["group"] == "admin":
                clone = dict(assigned); clone["path"] = f"/staff/page/{assigned_id}"; staff_map.append(clone)
        return render_template("page.html", page=page, data=data, pages=staff_map, csrf_token=csrf_value(),
            current_user=user, active_path=request.path, page_map=staff_map, admin_base_path="", staff_access_pages=staff_pages(user["id"]))


# ---------------------------------------------------------------------------
# Authentication and account APIs
# ---------------------------------------------------------------------------

def _issue_otp(email, purpose, user_id=None):
    db = get_db()
    previous = db.execute(
        "SELECT sent_at FROM email_otps WHERE email=? AND purpose=? ORDER BY id DESC LIMIT 1",
        (email, purpose),
    ).fetchone()
    if previous:
        recent = db.execute(
            "SELECT (strftime('%s','now') - strftime('%s',?)) AS elapsed", (previous["sent_at"],)
        ).fetchone()[0]
        if recent is not None and recent < current_app.config["OTP_RESEND_SECONDS"]:
            wait = current_app.config["OTP_RESEND_SECONDS"] - int(recent)
            raise ValueError(f"আবার OTP পাঠানোর আগে {max(1, wait)} সেকেন্ড অপেক্ষা করুন।")
    otp = make_otp()
    otp_hash = hash_otp(email, purpose, otp)
    expiry = f"+{current_app.config['OTP_TTL_MINUTES']} minutes"
    db.execute(
        "INSERT INTO email_otps(email,user_id,purpose,otp_hash,expires_at) VALUES(?,?,?,?,datetime('now',?))",
        (email, user_id, purpose, otp_hash, expiry),
    )
    email_sent = False
    try:
        email_sent = send_otp_email(email, otp, purpose)
    except RuntimeError:
        db.execute("DELETE FROM email_otps WHERE email=? AND purpose=? AND consumed_at IS NULL", (email, purpose))
        raise
    response = {"email": email, "expires_in_minutes": current_app.config["OTP_TTL_MINUTES"], "email_sent": email_sent}
    if current_app.config["DEV_SHOW_OTP"] and current_app.debug:
        response["dev_otp"] = otp
    return response


def register_auth_api(app):
    @app.post("/api/v1/auth/signup/start")
    def signup_start():
        payload = body_json()
        email = str(payload.get("email", "")).strip().lower()
        password = str(payload.get("password", ""))
        confirm = str(payload.get("confirm_password", ""))
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            return api_error("সঠিক ইমেইল ঠিকানা দিন।")
        if not password_is_strong(password):
            return api_error("পাসওয়ার্ড কমপক্ষে ৮ অক্ষরের হতে হবে এবং অক্ষর ও সংখ্যা থাকতে হবে।")
        if password != confirm:
            return api_error("দুইটি পাসওয়ার্ড মিলছে না।")
        db = get_db()
        blocked = db.execute("SELECT status FROM blocked_account_emails WHERE email=? COLLATE NOCASE", (email,)).fetchone()
        existing = db.execute("SELECT id,status FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone()
        blocked_by_delete = bool((blocked and blocked["status"] == "blocked") or (existing and existing["status"] == "deleted" and not (blocked and blocked["status"] == "allowed")))
        if blocked_by_delete:
            notice = "এই Gmail দিয়ে আগে TOTTHO অ্যাকাউন্ট খোলা হয়েছিল এবং Admin সেটি ডিলিট করেছেন। এই Gmail দিয়ে আর নতুন অ্যাকাউন্ট খোলা যাবে না। নতুন একটি Gmail ব্যবহার করুন।"
            try:
                from .mailer import send_deleted_account_notice
                send_deleted_account_notice(email)
            except Exception:
                current_app.logger.exception("Deleted-account notice email could not be sent")
            return api_error(notice, 403, "DELETED_ACCOUNT_EMAIL_BLOCKED")
        if existing and existing["status"] == "active":
            return api_error("এই ইমেইলে আগে থেকেই অ্যাকাউন্ট আছে। লগইন করুন।", 409, "EMAIL_EXISTS")
        if existing:
            user_id = existing["id"]
            db.execute("UPDATE users SET status='pending',updated_at=CURRENT_TIMESTAMP WHERE id=?", (user_id,))
            db.execute("INSERT INTO auth_credentials(user_id,password_hash,password_updated_at) VALUES(?,?,CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET password_hash=excluded.password_hash,password_updated_at=CURRENT_TIMESTAMP", (user_id, generate_password_hash(password)))
        else:
            user_id = db.execute("INSERT INTO users(email,status) VALUES(?,'pending')", (email,)).lastrowid
            db.execute("INSERT INTO auth_credentials(user_id,password_hash) VALUES(?,?)", (user_id, generate_password_hash(password)))
            db.execute("INSERT INTO user_profiles(user_id,display_name,username) VALUES(?,?,?)", (user_id, "", f"member-{user_id}"))
            for role in ("reader", "creator"):
                role_row = db.execute("SELECT id FROM roles WHERE name=?", (role,)).fetchone()
                if role_row:
                    db.execute("INSERT OR IGNORE INTO user_roles(user_id,role_id) VALUES(?,?)", (user_id, role_row["id"]))
        try:
            otp_result = _issue_otp(email, "signup", user_id)
        except ValueError as exc:
            return api_error(str(exc), 429, "OTP_COOLDOWN")
        except RuntimeError as exc:
            return api_error(str(exc), 503, "EMAIL_NOT_CONFIGURED")
        return api_ok({**otp_result, "next": "/name-setup"}, 201, "OTP পাঠানো হয়েছে। আগে আপনার নাম লিখুন।")

    @app.post("/api/v1/auth/signup/name")
    def signup_name():
        payload = body_json()
        email = str(payload.get("email", "")).strip().lower()
        name = str(payload.get("display_name", "")).strip()[:80]
        if not name:
            return api_error("আপনার নাম লিখুন।")
        row = get_db().execute("SELECT id FROM users WHERE email=? AND status='pending'", (email,)).fetchone()
        if not row:
            return api_error("সাইনআপ সেশন পাওয়া যায়নি। আবার শুরু করুন।", 404)
        username = slugify(name).replace("-", "")[:24] or f"member{row['id']}"
        username = f"{username}-{row['id']}"
        get_db().execute("UPDATE user_profiles SET display_name=?,username=?,updated_at=CURRENT_TIMESTAMP WHERE user_id=?", (name, username, row["id"]))
        return api_ok({"next": "/verify-otp?purpose=signup", "email": email}, message="নাম সংরক্ষণ হয়েছে। ইমেইলের OTP দিন।")

    @app.post("/api/v1/auth/signup/resend")
    def signup_resend():
        email = str(body_json().get("email", "")).strip().lower()
        row = get_db().execute("SELECT id FROM users WHERE email=? AND status='pending'", (email,)).fetchone()
        if not row:
            return api_error("সাইনআপের অপেক্ষমাণ অ্যাকাউন্ট পাওয়া যায়নি।", 404)
        try:
            return api_ok(_issue_otp(email, "signup", row["id"]), message="নতুন OTP পাঠানো হয়েছে।")
        except ValueError as exc:
            return api_error(str(exc), 429, "OTP_COOLDOWN")
        except RuntimeError as exc:
            return api_error(str(exc), 503, "EMAIL_NOT_CONFIGURED")

    @app.post("/api/v1/auth/signup/verify")
    def signup_verify():
        payload = body_json()
        email = str(payload.get("email", "")).strip().lower()
        otp = str(payload.get("otp", "")).strip()
        db = get_db()
        row = db.execute("SELECT * FROM email_otps WHERE email=? AND purpose='signup' AND consumed_at IS NULL ORDER BY id DESC LIMIT 1", (email,)).fetchone()
        if not row:
            return api_error("OTP পাওয়া যায়নি। আবার পাঠান।", 404)
        if row["attempts"] >= current_app.config["OTP_MAX_ATTEMPTS"]:
            return api_error("OTP চেষ্টা করার সীমা শেষ। নতুন OTP পাঠান।", 429)
        db.execute("UPDATE email_otps SET attempts=attempts+1 WHERE id=?", (row["id"],))
        if row["expires_at"] <= datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"):
            return api_error("OTP-এর মেয়াদ শেষ। নতুন OTP পাঠান।", 400, "OTP_EXPIRED")
        if not secrets.compare_digest(row["otp_hash"], hash_otp(email, "signup", otp)):
            return api_error("OTP সঠিক নয়। আবার চেষ্টা করুন।", 400, "OTP_INVALID")
        user_row = db.execute("SELECT id FROM users WHERE email=? AND status='pending'", (email,)).fetchone()
        if not user_row:
            return api_error("সাইনআপ অ্যাকাউন্ট পাওয়া যায়নি।", 404)
        db.execute("UPDATE email_otps SET consumed_at=CURRENT_TIMESTAMP WHERE id=?", (row["id"],))
        db.execute("UPDATE users SET status='active',email_verified_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?", (user_row["id"],))
        db.execute("DELETE FROM blocked_account_emails WHERE email=? COLLATE NOCASE", (email,))
        login_user(user_row["id"])
        log_audit("auth.signup.completed", "user", user_row["id"])
        return api_ok({"next": "/", "user": current_user()}, message="অ্যাকাউন্ট তৈরি হয়েছে।")

    @app.post("/api/v1/auth/login")
    def login():
        payload = body_json()
        email = str(payload.get("email", "")).strip().lower()
        password = str(payload.get("password", ""))
        db = get_db()
        row = db.execute(
            "SELECT u.id,u.email,u.status,c.password_hash FROM users u JOIN auth_credentials c ON c.user_id=u.id WHERE u.email=? COLLATE NOCASE",
            (email,),
        ).fetchone()
        if not row or row["status"] != "active" or not check_password_hash(row["password_hash"], password):
            return api_error("ইমেইল অথবা পাসওয়ার্ড সঠিক নয়।", 401, "LOGIN_FAILED")
        roles = [r[0] for r in db.execute("SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=?", (row["id"],)).fetchall()]
        if "admin" in roles and row["email"].lower() != configured_owner_email():
            return api_error("এই ইমেইলটি মূল Admin হিসেবে অনুমোদিত নয়।", 403, "OWNER_EMAIL_ONLY")
        if "admin" in roles:
            factors = db.execute("SELECT id,label FROM admin_security_factors WHERE user_id=? ORDER BY id", (row["id"],)).fetchall()
            if factors:
                import time
                session["pending_admin_factor_login"] = {"user_id": int(row["id"]), "expires": int(time.time()) + 300, "attempts": 0}
                return api_ok({"requires_security_factors": True, "factor_fields": [{"id": int(f["id"]), "label": f["label"]} for f in factors]}, message="অতিরিক্ত Admin Security যাচাই প্রয়োজন।")
        login_user(row["id"])
        log_audit("auth.login", "user", row["id"])
        next_path = "/staff" if "staff" in roles else (current_app.config["ADMIN_BASE_PATH"] if "admin" in roles else (request.args.get("next") or "/"))
        return api_ok({"next": next_path, "user": current_user()}, message="লগইন সফল হয়েছে।")

    @app.post("/api/v1/auth/login/admin-factors")
    def admin_login_factors_verify():
        import time
        pending = session.get("pending_admin_factor_login") or {}
        if not pending or int(pending.get("expires", 0)) < int(time.time()):
            session.pop("pending_admin_factor_login", None)
            return api_error("Admin Security session-এর মেয়াদ শেষ। আবার লগইন করুন।", 401, "MFA_EXPIRED")
        db = get_db()
        user = db.execute("SELECT id,email,status FROM users WHERE id=?", (pending.get("user_id"),)).fetchone()
        if not user or user["status"] != "active" or user["email"].lower() != configured_owner_email():
            session.pop("pending_admin_factor_login", None)
            return api_error("মূল Admin যাচাই করা যায়নি।", 403, "OWNER_EMAIL_ONLY")
        from werkzeug.security import check_password_hash as verify_hash
        factors = db.execute("SELECT id,label,secret_hash FROM admin_security_factors WHERE user_id=? ORDER BY id", (user["id"],)).fetchall()
        values = body_json().get("values") or {}
        valid = bool(factors)
        for factor in factors:
            supplied = str(values.get(str(factor["id"]), ""))
            if not supplied or not verify_hash(factor["secret_hash"], supplied):
                valid = False
        if not valid:
            pending["attempts"] = int(pending.get("attempts", 0)) + 1
            if pending["attempts"] >= 5:
                session.pop("pending_admin_factor_login", None)
                return api_error("৫ বার ভুল হওয়ায় Admin Security যাচাই বন্ধ হয়েছে। আবার লগইন করুন।", 429, "MFA_LOCKED")
            session["pending_admin_factor_login"] = pending
            return api_error("এক বা একাধিক Security Value ভুল হয়েছে। আবার চেষ্টা করুন।", 401, "MFA_INVALID")
        session.pop("pending_admin_factor_login", None)
        login_user(user["id"])
        log_audit("auth.admin.mfa_login", "user", user["id"])
        return api_ok({"next": current_app.config["ADMIN_BASE_PATH"], "user": current_user()}, message="Admin Security যাচাই সফল।")

    @app.post("/api/v1/auth/logout")
    @api_login_required
    def logout():
        user = current_user()
        log_audit("auth.logout", "user", user["id"])
        logout_user()
        return api_ok({"next": "/"}, message="লগআউট হয়েছে।")

    @app.post("/api/v1/auth/password/forgot")
    def password_forgot():
        email = str(body_json().get("email", "")).strip().lower()
        db = get_db()
        row = db.execute("SELECT id,email,status FROM users WHERE email=? COLLATE NOCASE AND status='active'", (email,)).fetchone()
        # For Admin accounts, only the explicitly configured single owner Gmail may reset credentials.
        if row:
            roles = [r[0] for r in db.execute("SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=?", (row["id"],)).fetchall()]
            if "admin" in roles and email != configured_owner_email():
                return api_ok({"email": email, "next": "/reset-password"}, message="ইমেইল থাকলে OTP পাঠানো হবে।")
        # Do not reveal whether the email exists.
        if not row:
            return api_ok({"email": email, "next": "/reset-password"}, message="ইমেইল থাকলে OTP পাঠানো হবে।")
        try:
            result = _issue_otp(email, "password_reset", row["id"])
        except ValueError as exc:
            return api_error(str(exc), 429, "OTP_COOLDOWN")
        except RuntimeError as exc:
            return api_error(str(exc), 503, "EMAIL_NOT_CONFIGURED")
        return api_ok({**result, "next": "/reset-password"}, message="পাসওয়ার্ড রিসেট OTP পাঠানো হয়েছে।")

    @app.post("/api/v1/auth/password/reset")
    def password_reset():
        payload = body_json()
        email = str(payload.get("email", "")).strip().lower()
        otp = str(payload.get("otp", "")).strip()
        password = str(payload.get("password", ""))
        confirm = str(payload.get("confirm_password", ""))
        if not password_is_strong(password):
            return api_error("পাসওয়ার্ড কমপক্ষে ৮ অক্ষরের হতে হবে এবং অক্ষর ও সংখ্যা থাকতে হবে।")
        if password != confirm:
            return api_error("দুইটি পাসওয়ার্ড মিলছে না।")
        db = get_db()
        account = db.execute("SELECT id,email FROM users WHERE email=? COLLATE NOCASE AND status='active'", (email,)).fetchone()
        if account:
            account_roles = [r[0] for r in db.execute("SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id=r.id WHERE ur.user_id=?", (account["id"],)).fetchall()]
            if "admin" in account_roles and email != configured_owner_email():
                return api_error("এই Admin ইমেইলটি পাসওয়ার্ড রিসেটের জন্য অনুমোদিত নয়।", 403, "OWNER_EMAIL_ONLY")
        row = db.execute("SELECT * FROM email_otps WHERE email=? AND purpose='password_reset' AND consumed_at IS NULL ORDER BY id DESC LIMIT 1", (email,)).fetchone()
        if not row or row["attempts"] >= current_app.config["OTP_MAX_ATTEMPTS"]:
            return api_error("OTP পাওয়া যায়নি অথবা চেষ্টা করার সীমা শেষ।", 400)
        db.execute("UPDATE email_otps SET attempts=attempts+1 WHERE id=?", (row["id"],))
        if row["expires_at"] <= datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S") or not secrets.compare_digest(row["otp_hash"], hash_otp(email, "password_reset", otp)):
            return api_error("OTP সঠিক নয় অথবা মেয়াদ শেষ।", 400)
        db.execute("UPDATE auth_credentials SET password_hash=?,password_updated_at=CURRENT_TIMESTAMP WHERE user_id=?", (generate_password_hash(password), row["user_id"]))
        db.execute("UPDATE email_otps SET consumed_at=CURRENT_TIMESTAMP WHERE id=?", (row["id"],))
        db.execute("UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=? AND revoked_at IS NULL", (row["user_id"],))
        log_audit("auth.password.reset", "user", row["user_id"])
        return api_ok({"next": "/login"}, message="নতুন পাসওয়ার্ড সংরক্ষণ হয়েছে। আবার লগইন করুন।")

    @app.get("/api/v1/usernames/suggestions")
    def username_suggestions():
        from .admin_features import _normal_username, _username_available
        raw = str(request.args.get("username", ""))
        base = _normal_username(raw)
        if len(base) < 3:
            return api_error("Username কমপক্ষে ৩ অক্ষরের হতে হবে।")
        user = current_user()
        exclude_id = user["id"] if user else None
        available = _username_available(base, exclude_id)
        suggestions = []
        stem = base[:24]
        number = 2
        while len(suggestions) < 3 and number < 10000:
            candidate = f"{stem}{number}"
            if _username_available(candidate, exclude_id):
                suggestions.append(candidate)
            number += 1
        return api_ok({"username": base, "available": available, "suggestions": suggestions})

    @app.get("/api/v1/session")
    def session_info():
        return api_ok({"user": current_user(), "csrf_token": csrf_value()})


# ---------------------------------------------------------------------------
# Content, profile, media, CMS, admin APIs
# ---------------------------------------------------------------------------

def register_content_api(app):
    @app.get("/api/v1/search")
    def search_api():
        q = request.args.get("q", "").strip()[:120]
        if not q:
            return api_ok({"articles": [], "videos": [], "count": 0})
        articles = query_articles(30, "newest", q=q)
        videos = query_videos(20, q=q)
        user = current_user()
        get_db().execute("INSERT INTO search_queries(user_id,query_text,result_count) VALUES(?,?,?)", (user["id"] if user else None, q, len(articles)+len(videos)))
        log_event("search", actor_id=user["id"] if user else None)
        return api_ok({"articles": articles, "videos": videos, "count": len(articles)+len(videos)})

    @app.post("/api/v1/articles")
    @api_login_required
    def article_create():
        user = current_user(); payload = body_json()
        title = str(payload.get("title", "")).strip()[:180]
        excerpt = str(payload.get("excerpt", "")).strip()[:500]
        body_html = sanitize_rich_html(str(payload.get("body_html", "")))
        category_id = payload.get("category_id")
        status = "published" if payload.get("publish") else "draft"
        if not title:
            return api_error("আর্টিকেলের শিরোনাম প্রয়োজন।")
        if category_id not in (None, ""):
            try:
                category_id = int(category_id)
            except (TypeError, ValueError):
                return api_error("ক্যাটাগরি সঠিক নয়।")
            if not get_db().execute("SELECT id FROM categories WHERE id=? AND is_active=1", (category_id,)).fetchone():
                return api_error("নির্বাচিত ক্যাটাগরি পাওয়া যায়নি।")
        cover_media_id = payload.get("cover_media_id")
        if cover_media_id:
            try:
                cover_media_id = int(cover_media_id)
            except (TypeError, ValueError):
                return api_error("কভার ছবি সঠিক নয়।")
            if not get_db().execute("SELECT id FROM media_assets WHERE id=? AND owner_id=?", (cover_media_id, user["id"])).fetchone():
                return api_error("এই কভার ছবিটি ব্যবহারের অনুমতি নেই।", 403)
        if not get_setting("allow_user_publish", True) and "admin" not in user["roles"]:
            status = "pending"
        slug = create_slug("articles", title)
        db = get_db()
        article_id = db.execute(
            "INSERT INTO articles(author_id,title,slug,excerpt,status,published_at) VALUES(?,?,?,?,?,CASE WHEN ?='published' THEN CURRENT_TIMESTAMP ELSE NULL END)",
            (user["id"], title, slug, excerpt, status, status),
        ).lastrowid
        db.execute("INSERT INTO article_blocks(article_id,position,block_type,payload_json) VALUES(?,0,'rich_html',?)", (article_id, json.dumps({"html": body_html}, ensure_ascii=False)))
        if category_id:
            db.execute("INSERT OR IGNORE INTO article_categories(article_id,category_id,is_primary) VALUES(?,?,1)", (article_id, int(category_id)))
        if cover_media_id:
            db.execute("INSERT INTO content_media(media_id,entity_type,entity_id,usage_role) VALUES(?,'article',?,'cover')", (cover_media_id, article_id))
        if status == "published":
            db.execute("INSERT OR IGNORE INTO search_documents(entity_type,entity_id,indexed_text) VALUES('article',?,?)", (article_id, f"{title} {excerpt} {body_html}"))
        log_audit("article.created", "article", article_id, {"status": status})
        return api_ok({"id": article_id, "slug": slug, "url": url_for("page_8", slug=slug), "status": status}, 201, "আর্টিকেল সংরক্ষণ হয়েছে।")

    @app.patch("/api/v1/articles/<int:article_id>")
    @api_login_required
    def article_update(article_id):
        user = current_user(); payload = body_json(); db = get_db()
        row = db.execute("SELECT * FROM articles WHERE id=?", (article_id,)).fetchone()
        if not row:
            return api_error("আর্টিকেল পাওয়া যায়নি।", 404)
        if row["author_id"] != user["id"] and "admin" not in user["roles"]:
            return api_error("এই আর্টিকেল সম্পাদনার অনুমতি নেই।", 403, "FORBIDDEN")
        title = str(payload.get("title", row["title"])).strip()[:180]
        excerpt = str(payload.get("excerpt", row["excerpt"])).strip()[:500]
        body_html = sanitize_rich_html(str(payload.get("body_html", "")))
        slug = row["slug"] if title == row["title"] else create_slug("articles", title, article_id)
        publish = bool(payload.get("publish"))
        status = "published" if publish else (row["status"] if row["status"] == "published" else "draft")
        category_id = None
        if "category_id" in payload and payload.get("category_id") not in (None, ""):
            try:
                category_id = int(payload.get("category_id"))
            except (TypeError, ValueError):
                return api_error("ক্যাটাগরি সঠিক নয়।")
            if not db.execute("SELECT id FROM categories WHERE id=? AND is_active=1", (category_id,)).fetchone():
                return api_error("নির্বাচিত ক্যাটাগরি পাওয়া যায়নি।")
        cover_media_id = payload.get("cover_media_id")
        if cover_media_id:
            try:
                cover_media_id = int(cover_media_id)
            except (TypeError, ValueError):
                return api_error("কভার ছবি সঠিক নয়।")
            allowed_media = db.execute("SELECT id FROM media_assets WHERE id=? AND (owner_id=? OR ?='admin')", (cover_media_id, user["id"], 'admin' if 'admin' in user['roles'] else '')).fetchone()
            if not allowed_media:
                return api_error("এই কভার ছবিটি ব্যবহারের অনুমতি নেই।", 403)
        db.execute("UPDATE articles SET title=?,slug=?,excerpt=?,status=?,published_at=CASE WHEN ?='published' THEN COALESCE(published_at,CURRENT_TIMESTAMP) ELSE published_at END,updated_at=CURRENT_TIMESTAMP WHERE id=?", (title,slug,excerpt,status,status,article_id))
        db.execute("DELETE FROM article_blocks WHERE article_id=?", (article_id,))
        db.execute("INSERT INTO article_blocks(article_id,position,block_type,payload_json) VALUES(?,0,'rich_html',?)", (article_id, json.dumps({"html":body_html},ensure_ascii=False)))
        if "category_id" in payload:
            db.execute("DELETE FROM article_categories WHERE article_id=?", (article_id,))
            if category_id is not None:
                db.execute("INSERT INTO article_categories(article_id,category_id,is_primary) VALUES(?,?,1)", (article_id, category_id))
        if cover_media_id:
            db.execute("DELETE FROM content_media WHERE entity_type='article' AND entity_id=? AND usage_role='cover'", (article_id,))
            db.execute("INSERT INTO content_media(media_id,entity_type,entity_id,usage_role) VALUES(?,'article',?,'cover')", (cover_media_id, article_id))
        log_audit("article.updated", "article", article_id, {"status": status})
        return api_ok({"id": article_id, "slug": slug, "url": url_for("page_8", slug=slug), "status": status}, message="পরিবর্তন সংরক্ষণ হয়েছে।")

    @app.post("/api/v1/articles/<int:article_id>/archive")
    @api_login_required
    def article_archive(article_id):
        user = current_user(); db = get_db()
        row = db.execute("SELECT author_id FROM articles WHERE id=?", (article_id,)).fetchone()
        if not row:
            return api_error("আর্টিকেল পাওয়া যায়নি।", 404)
        if row["author_id"] != user["id"] and "admin" not in user["roles"]:
            return api_error("অনুমতি নেই।", 403)
        db.execute("UPDATE articles SET status='archived',updated_at=CURRENT_TIMESTAMP WHERE id=?", (article_id,))
        log_audit("article.archived", "article", article_id)
        return api_ok(message="আর্টিকেল আর্কাইভ হয়েছে।")

    @app.post("/api/v1/articles/<int:article_id>/comments")
    @api_login_required
    def article_comment(article_id):
        user = current_user(); payload = body_json(); body = str(payload.get("body", "")).strip()[:3000]
        if not body:
            return api_error("কমেন্ট লিখুন।")
        article = get_db().execute("SELECT id FROM articles WHERE id=? AND status='published'", (article_id,)).fetchone()
        if not article:
            return api_error("আর্টিকেল পাওয়া যায়নি।", 404)
        comment_id = get_db().execute("INSERT INTO comments(article_id,user_id,body) VALUES(?,?,?)", (article_id,user["id"],body)).lastrowid
        log_audit("comment.created", "comment", comment_id)
        return api_ok({"id": comment_id}, 201, "কমেন্ট প্রকাশ হয়েছে।")

    @app.post("/api/v1/articles/<int:article_id>/rating")
    @api_login_required
    def article_rating(article_id):
        user = current_user(); score = body_json().get("score")
        try: score = int(score)
        except (TypeError, ValueError): return api_error("১ থেকে ৫-এর মধ্যে রেটিং দিন।")
        if score < 1 or score > 5: return api_error("১ থেকে ৫-এর মধ্যে রেটিং দিন।")
        get_db().execute("INSERT INTO ratings(article_id,user_id,score) VALUES(?,?,?) ON CONFLICT(article_id,user_id) DO UPDATE SET score=excluded.score,updated_at=CURRENT_TIMESTAMP", (article_id,user["id"],score))
        return api_ok({"score": score}, message="রেটিং সংরক্ষণ হয়েছে।")

    @app.post("/api/v1/articles/<int:article_id>/save")
    @api_login_required
    def article_save(article_id):
        user = current_user()
        get_db().execute("INSERT OR IGNORE INTO saved_articles(user_id,article_id) VALUES(?,?)", (user["id"],article_id))
        return api_ok(message="সেভ করা হয়েছে।")

    @app.delete("/api/v1/articles/<int:article_id>/save")
    @api_login_required
    def article_unsave(article_id):
        user = current_user()
        get_db().execute("DELETE FROM saved_articles WHERE user_id=? AND article_id=?", (user["id"],article_id))
        return api_ok(message="সেভ তালিকা থেকে সরানো হয়েছে।")

    @app.post("/api/v1/videos")
    @api_login_required
    def video_create():
        user = current_user(); payload = body_json()
        title = str(payload.get("title", "")).strip()[:180]
        source_url = str(payload.get("source_url", "")).strip()
        description = str(payload.get("description", "")).strip()[:1000]
        if not title or not safe_video_embed(source_url):
            return api_error("শিরোনাম এবং সমর্থিত YouTube/Vimeo লিংক দিন।")
        slug = create_slug("videos", title)
        status = "published" if payload.get("publish") else "draft"
        video_id = get_db().execute("INSERT INTO videos(author_id,title,slug,description,source_url,status,published_at) VALUES(?,?,?,?,?,?,CASE WHEN ?='published' THEN CURRENT_TIMESTAMP ELSE NULL END)", (user["id"],title,slug,description,source_url,status,status)).lastrowid
        log_audit("video.created", "video", video_id, {"status":status})
        return api_ok({"id":video_id,"slug":slug,"url":url_for("page_9",slug=slug)},201,"ভিডিও লিংক সংরক্ষণ হয়েছে।")

    @app.post("/api/v1/creators/<int:creator_id>/follow")
    @api_login_required
    def creator_follow(creator_id):
        user = current_user()
        if creator_id == user["id"]: return api_error("নিজেকে Follow করা যাবে না।")
        get_db().execute("INSERT OR IGNORE INTO creator_follows(follower_user_id,creator_user_id) VALUES(?,?)", (user["id"],creator_id))
        return api_ok(message="Creator Follow করা হয়েছে।")

    @app.delete("/api/v1/creators/<int:creator_id>/follow")
    @api_login_required
    def creator_unfollow(creator_id):
        user = current_user(); get_db().execute("DELETE FROM creator_follows WHERE follower_user_id=? AND creator_user_id=?", (user["id"],creator_id))
        return api_ok(message="Follow বাতিল হয়েছে।")

    @app.patch("/api/v1/me/profile")
    @api_login_required
    def profile_update():
        user = current_user(); payload = body_json()
        display_name = str(payload.get("display_name", "")).strip()[:80]
        bio = str(payload.get("bio", "")).strip()[:1000]
        username = str(payload.get("username", "")).strip().lstrip("@").lower()
        if not display_name: return api_error("নাম লিখুন।")
        if username:
            import re as _re
            username = _re.sub(r"[^a-z0-9_.]", "", username)[:30]
            if len(username) < 3: return api_error("Username কমপক্ষে ৩ অক্ষরের হতে হবে।")
            taken = get_db().execute("SELECT 1 FROM user_profiles WHERE username=? COLLATE NOCASE AND user_id<>?", (username,user["id"])).fetchone()
            if taken: return api_error("এই Username আগে থেকেই নেওয়া হয়েছে।")
        profile = get_db().execute("SELECT avatar_media_id,cover_media_id FROM user_profiles WHERE user_id=?",(user["id"],)).fetchone()
        avatar_id = payload.get("avatar_media_id", profile["avatar_media_id"])
        cover_id = payload.get("cover_media_id", profile["cover_media_id"])
        for media_id in (avatar_id, cover_id):
            if media_id not in (None, "") and not get_db().execute("SELECT id FROM media_assets WHERE id=? AND (owner_id=? OR owner_id IS NULL)",(int(media_id),user["id"])).fetchone():
                return api_error("নির্বাচিত ছবিটি আপনার মিডিয়া লাইব্রেরিতে নেই।",403)
        get_db().execute("UPDATE user_profiles SET display_name=?,bio=?,username=COALESCE(NULLIF(?,''),username),avatar_media_id=?,cover_media_id=?,updated_at=CURRENT_TIMESTAMP WHERE user_id=?", (display_name,bio,username,avatar_id or None,cover_id or None,user["id"]))
        log_audit("profile.updated", "user", user["id"], {"username": username})
        return api_ok(message="নাম, Bio, Username, Profile Photo ও Banner আপডেট হয়েছে।")

    @app.post("/api/v1/media/upload")
    @api_login_required
    def media_upload():
        file = request.files.get("file")
        if not file or not file.filename:
            return api_error("একটি ছবি নির্বাচন করুন।")
        ext = Path(file.filename).suffix.lower()
        allowed = {".jpg", ".jpeg", ".png", ".webp", ".gif"}
        if ext not in allowed:
            return api_error("শুধু JPG, PNG, WEBP বা GIF ছবি আপলোড করা যাবে।")
        data = file.read(current_app.config["MAX_CONTENT_LENGTH"] + 1)
        if not data or len(data) > current_app.config["MAX_CONTENT_LENGTH"]:
            return api_error("ফাইলের আকার সীমা ছাড়িয়েছে।")
        valid = (
            (ext in {".jpg", ".jpeg"} and data[:3] == b"\xff\xd8\xff") or
            (ext == ".png" and data.startswith(b"\x89PNG\r\n\x1a\n")) or
            (ext == ".gif" and data[:6] in {b"GIF87a", b"GIF89a"}) or
            (ext == ".webp" and data[:4] == b"RIFF" and data[8:12] == b"WEBP")
        )
        if not valid:
            return api_error("ফাইলের কনটেন্ট ও এক্সটেনশন মেলেনি।")
        purpose = str(request.form.get("purpose", "general")).strip().lower()
        purpose_folder = purpose if purpose in {"general", "original", "processed", "profiles", "site", "articles", "videos", "thumbnails", "temporary"} else "general"
        storage_key = f"{purpose_folder}/{uuid.uuid4().hex}{ext}"
        upload_root = Path(current_app.config["UPLOAD_FOLDER"])
        upload_dir = upload_root / purpose_folder
        upload_dir.mkdir(parents=True, exist_ok=True)
        (upload_dir / Path(storage_key).name).write_bytes(data)
        mime = mimetypes.guess_type(storage_key)[0] or "application/octet-stream"
        user = current_user()
        media_id = get_db().execute("INSERT INTO media_assets(owner_id,storage_key,original_name,mime_type,size_bytes) VALUES(?,?,?,?,?)", (user["id"],storage_key,secure_filename(file.filename)[:160],mime,len(data))).lastrowid
        log_audit("media.uploaded", "media", media_id)
        return api_ok({"id":media_id,"url":url_for("serve_media",storage_key=storage_key),"storage_key":storage_key},201,"ছবি আপলোড হয়েছে।")

    @app.get("/api/v1/admin/categories")
    @role_required("admin")
    def categories_list():
        return api_ok([dict(r) for r in get_db().execute("SELECT * FROM categories ORDER BY sort_order,name").fetchall()])

    @app.post("/api/v1/admin/categories")
    @role_required("admin")
    def category_create():
        payload = body_json(); name = str(payload.get("name", "")).strip()[:80]
        if not name: return api_error("ক্যাটাগরির নাম লিখুন।")
        slug = create_slug("categories", str(payload.get("slug") or name))
        # Main-category page only; child categories are managed from the dedicated Subcategory page.
        cid = get_db().execute("INSERT INTO categories(parent_id,name,slug,description,sort_order) VALUES(NULL,?,?,?,?)", (name,slug,str(payload.get("description",""))[:500],int(payload.get("sort_order",0)))).lastrowid
        log_audit("category.created", "category", cid)
        return api_ok({"id":cid,"slug":slug},201,"ক্যাটাগরি তৈরি হয়েছে।")

    @app.patch("/api/v1/admin/categories/<int:category_id>")
    @role_required("admin")
    def category_update(category_id):
        payload=body_json(); db=get_db(); row=db.execute("SELECT * FROM categories WHERE id=?",(category_id,)).fetchone()
        if not row: return api_error("ক্যাটাগরি পাওয়া যায়নি।",404)
        if row["parent_id"] is not None: return api_error("Subcategory পরিবর্তনের জন্য Subcategory Management পেজ ব্যবহার করুন।", 403)
        name=str(payload.get("name",row["name"])).strip()[:80]
        if not name: return api_error("ক্যাটাগরির নাম খালি রাখা যাবে না।")
        requested_slug=str(payload.get("slug",row["slug"])).strip()
        slug=create_slug("categories", requested_slug) if requested_slug and requested_slug != row["slug"] else row["slug"]
        # Keep main categories at the top level. Parent changes happen only in the Subcategory tool.
        db.execute("UPDATE categories SET name=?,slug=?,description=?,parent_id=NULL,sort_order=?,is_active=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",(name,slug,str(payload.get("description",row["description"]))[:500],int(payload.get("sort_order",row["sort_order"])),int(payload.get("is_active",row["is_active"])),category_id))
        log_audit("category.updated","category",category_id,{"slug":slug})
        return api_ok({"slug":slug},message="ক্যাটাগরি আপডেট হয়েছে।")

    @app.delete("/api/v1/admin/categories/<int:category_id>")
    @role_required("admin")
    def category_delete(category_id):
        get_db().execute("UPDATE categories SET is_active=0 WHERE id=?",(category_id,))
        log_audit("category.disabled","category",category_id)
        return api_ok(message="ক্যাটাগরি নিষ্ক্রিয় হয়েছে।")

    @app.get("/api/v1/admin/subcategories")
    @role_required("admin")
    def subcategories_list():
        rows = get_db().execute("SELECT child.*,parent.name AS parent_name FROM categories child JOIN categories parent ON parent.id=child.parent_id ORDER BY parent.name,child.sort_order,child.name").fetchall()
        return api_ok([dict(row) for row in rows])

    @app.post("/api/v1/admin/subcategories")
    @role_required("admin")
    def subcategory_create():
        payload = body_json(); db = get_db()
        name = str(payload.get("name", "")).strip()[:80]
        try: parent_id = int(payload.get("parent_id"))
        except (TypeError, ValueError): return api_error("একটি Main Category নির্বাচন করুন।")
        parent = db.execute("SELECT id FROM categories WHERE id=? AND parent_id IS NULL AND is_active=1", (parent_id,)).fetchone()
        if not parent: return api_error("নির্বাচিত Main Category পাওয়া যায়নি।")
        if not name: return api_error("Subcategory-এর নাম লিখুন।")
        slug = create_slug("categories", str(payload.get("slug") or name))
        category_id = db.execute("INSERT INTO categories(parent_id,name,slug,description,sort_order) VALUES(?,?,?,?,?)", (parent_id,name,slug,str(payload.get("description", ""))[:500],int(payload.get("sort_order",0)))).lastrowid
        log_audit("subcategory.created", "category", category_id, {"parent_id": parent_id})
        return api_ok({"id": category_id, "slug": slug}, 201, "Subcategory তৈরি হয়েছে।")

    @app.patch("/api/v1/admin/subcategories/<int:category_id>")
    @role_required("admin")
    def subcategory_update(category_id):
        payload = body_json(); db = get_db()
        row = db.execute("SELECT * FROM categories WHERE id=? AND parent_id IS NOT NULL", (category_id,)).fetchone()
        if not row: return api_error("Subcategory পাওয়া যায়নি।", 404)
        name = str(payload.get("name", row["name"])).strip()[:80]
        if not name: return api_error("নাম খালি রাখা যাবে না।")
        try: parent_id = int(payload.get("parent_id", row["parent_id"]))
        except (TypeError, ValueError): return api_error("Main Category সঠিক নয়।")
        if not db.execute("SELECT id FROM categories WHERE id=? AND parent_id IS NULL", (parent_id,)).fetchone(): return api_error("Parent অবশ্যই একটি Main Category হতে হবে।")
        raw_slug = str(payload.get("slug", row["slug"])).strip()
        slug = create_slug("categories", raw_slug) if raw_slug and raw_slug != row["slug"] else row["slug"]
        db.execute("UPDATE categories SET parent_id=?,name=?,slug=?,description=?,sort_order=?,is_active=?,updated_at=CURRENT_TIMESTAMP WHERE id=?", (parent_id,name,slug,str(payload.get("description", row["description"]))[:500],int(payload.get("sort_order",row["sort_order"])),int(payload.get("is_active",row["is_active"])),category_id))
        log_audit("subcategory.updated", "category", category_id, {"parent_id": parent_id})
        return api_ok(message="Subcategory আপডেট হয়েছে।")

    @app.delete("/api/v1/admin/subcategories/<int:category_id>")
    @role_required("admin")
    def subcategory_delete(category_id):
        db = get_db()
        cur = db.execute("UPDATE categories SET is_active=0,updated_at=CURRENT_TIMESTAMP WHERE id=? AND parent_id IS NOT NULL", (category_id,))
        if not cur.rowcount: return api_error("Subcategory পাওয়া যায়নি।", 404)
        log_audit("subcategory.disabled", "category", category_id)
        return api_ok(message="Subcategory নিষ্ক্রিয় করা হয়েছে। পুরোনো Article সম্পর্ক অক্ষত আছে।")

    @app.post("/api/v1/admin/tags")
    @role_required("admin")
    def tag_create():
        payload=body_json(); name=str(payload.get("name"," ")).strip()[:80]
        if not name: return api_error("ট্যাগের নাম লিখুন।")
        slug=create_slug("tags",name)
        tag_id=get_db().execute("INSERT INTO tags(name,slug) VALUES(?,?)",(name,slug)).lastrowid
        return api_ok({"id":tag_id,"slug":slug},201,"ট্যাগ তৈরি হয়েছে।")

    @app.get("/api/v1/admin/banners")
    @role_required("admin")
    def banners_get():
        settings=get_db().execute("SELECT * FROM banner_settings WHERE id=1").fetchone()
        selected=[dict(r) for r in get_db().execute("SELECT bi.*,a.title,a.slug FROM banner_items bi JOIN articles a ON a.id=bi.article_id ORDER BY bi.position").fetchall()]
        return api_ok({"settings":dict(settings),"manual_items":selected})

    @app.put("/api/v1/admin/banners")
    @role_required("admin")
    def banners_put():
        payload=body_json(); mode=payload.get("selection_mode","latest3")
        if mode not in {"latest3","most_viewed3","manual"}: return api_error("ব্যানার মোড সঠিক নয়।")
        interval=max(2000,min(20000,int(payload.get("slide_interval_ms",5000))))
        get_db().execute("UPDATE banner_settings SET selection_mode=?,slide_interval_ms=?,autoplay=?,transition=?,is_enabled=?,updated_at=CURRENT_TIMESTAMP WHERE id=1",(mode,interval,int(bool(payload.get("autoplay",True))),payload.get("transition","slide"),int(bool(payload.get("is_enabled",True)))))
        if mode == "manual":
            ids=payload.get("article_ids",[])[:3]
            get_db().execute("UPDATE banner_items SET is_active=0")
            for position, article_id in enumerate(ids):
                get_db().execute("INSERT INTO banner_items(article_id,position,is_active) VALUES(?,?,1) ON CONFLICT(article_id) DO UPDATE SET position=excluded.position,is_active=1",(int(article_id),position))
        log_audit("cms.banners.updated","banner_settings",1,{"mode":mode})
        return api_ok(message="ব্যানার সেটিংস প্রকাশ হয়েছে।")

    @app.get("/api/v1/admin/homepage")
    @role_required("admin")
    def homepage_get():
        return api_ok([dict(r) for r in get_db().execute("SELECT * FROM homepage_sections ORDER BY position,id").fetchall()])

    @app.put("/api/v1/admin/homepage")
    @role_required("admin")
    def homepage_put():
        payload=body_json(); sections=payload.get("sections",[])
        sections = sections[:20] if isinstance(sections, list) else []
        active_keys = [str(item.get("section_key", f"section-{position}"))[:80] for position, item in enumerate(sections)]
        db = get_db()
        if active_keys:
            placeholders = ",".join("?" for _ in active_keys)
            db.execute(f"UPDATE homepage_sections SET is_visible=0 WHERE section_key NOT IN ({placeholders})", active_keys)
        else:
            db.execute("UPDATE homepage_sections SET is_visible=0")
        for position,item in enumerate(sections):
            key=str(item.get("section_key",f"section-{position}"))[:80]
            config=item.get("config",{}) if isinstance(item.get("config",{}), dict) else {}
            source=str(config.get("source") or item.get("section_type","newest"))
            if source not in {"newest", "popular", "videos", "category"}: return api_error("Homepage section source সঠিক নয়।")
            if source == "category":
                try: category_id=int(config.get("category_id"))
                except (TypeError,ValueError): return api_error("Category বেছে নিন।")
                if not get_db().execute("SELECT 1 FROM categories WHERE id=? AND is_active=1", (category_id,)).fetchone(): return api_error("নির্বাচিত Category পাওয়া যায়নি।")
                config["category_id"] = category_id
            config["title"] = str(config.get("title", "Section")).strip()[:100] or "Section"
            config["limit"] = 8
            config["source"] = source
            config["view_all_url"] = ""
            saved_type = "videos" if source == "videos" else "popular" if source == "popular" else "articles"
            get_db().execute("INSERT INTO homepage_sections(section_key,section_type,config_json,position,is_visible,version,updated_at) VALUES(?,?,?,?,?,1,CURRENT_TIMESTAMP) ON CONFLICT(section_key) DO UPDATE SET section_type=excluded.section_type,config_json=excluded.config_json,position=excluded.position,is_visible=excluded.is_visible,version=homepage_sections.version+1,updated_at=CURRENT_TIMESTAMP",(key,saved_type,json.dumps(config,ensure_ascii=False),position,int(bool(item.get("is_visible",True)))))
        log_audit("cms.homepage.published","homepage",1,{"sections":len(sections)})
        return api_ok(message="হোমপেজের পরিবর্তন প্রকাশ হয়েছে।")

    @app.put("/api/v1/admin/settings")
    @role_required("admin")
    def settings_put():
        payload=body_json(); user=current_user()
        allowed={"site_name","site_tagline","article_access_policy","allow_user_publish","maintenance_mode","brand_primary","brand_accent","copyright_text","site_logo_media_id","site_banner_media_id"}
        for key,value in payload.items():
            if key not in allowed: continue
            if key=="article_access_policy" and value not in {"public","login_required"}: continue
            if key in {"site_logo_media_id", "site_banner_media_id"} and value not in (None, ""):
                try: value=int(value)
                except (TypeError,ValueError): return api_error("Media ID সঠিক নয়।")
                if not get_db().execute("SELECT 1 FROM media_assets WHERE id=?",(value,)).fetchone(): return api_error("ছবিটি Media Gallery-তে নেই।")
            if key=="copyright_text": value=str(value or "")[:240]
            set_setting(key,value,True,user["id"])
        log_audit("settings.updated","site_settings",0,{"keys":list(payload.keys())})
        return api_ok(message="সাইট সেটিংস সংরক্ষণ হয়েছে।")

    @app.put("/api/v1/admin/navigation")
    @role_required("admin")
    def navigation_put():
        payload=body_json(); items=payload.get("items",[])
        db=get_db(); row=db.execute("SELECT id FROM navigation_menus WHERE location='header'").fetchone()
        if not row:
            menu_id=db.execute("INSERT INTO navigation_menus(location,title,is_published) VALUES('header','Main Navigation',1)").lastrowid
        else: menu_id=row["id"]
        db.execute("DELETE FROM navigation_items WHERE menu_id=?",(menu_id,))
        for pos,item in enumerate(items[:15]):
            label=str(item.get("label",""))[:60]; target=str(item.get("target_value","/"))[:240]
            if label and target.startswith("/"):
                db.execute("INSERT INTO navigation_items(menu_id,label,target_type,target_value,position,is_visible) VALUES(?,?,'internal',?,?,?)",(menu_id,label,target,pos,int(bool(item.get("is_visible",True)))))
        log_audit("cms.navigation.updated","navigation",menu_id)
        return api_ok(message="নেভিগেশন সংরক্ষণ হয়েছে।")

    @app.put("/api/v1/admin/footer")
    @role_required("admin")
    def footer_put():
        payload=body_json(); sections=payload.get("sections",[]); db=get_db()
        sections = sections[:8] if isinstance(sections, list) else []
        db.execute("DELETE FROM footer_sections")
        for position,section in enumerate(sections):
            title = str(section.get("title", "")).strip()[:80]
            if not title:
                continue
            sid=db.execute("INSERT INTO footer_sections(title,position,is_visible) VALUES(?,?,?)",(title,position,int(bool(section.get("is_visible",True))))).lastrowid
            items = section.get("items", []) if isinstance(section.get("items", []), list) else []
            for item_pos,item in enumerate(items[:12]):
                label = str(item.get("label", "")).strip()[:80]
                url=str(item.get("url","/" )).strip()[:240]
                if label and (url.startswith("/") and not url.startswith("//") or url.startswith("https://")):
                    db.execute("INSERT INTO footer_items(section_id,label,target_url,position) VALUES(?,?,?,?)",(sid,label,url,item_pos))
        log_audit("cms.footer.updated","footer",0)
        return api_ok(message="ফুটার সংরক্ষণ হয়েছে।")

    @app.get("/api/v1/admin/users")
    @role_required("admin")
    def users_get():
        actor=current_user()
        return api_ok([dict(r) for r in get_db().execute("SELECT u.id,u.email,u.status,u.created_at,p.display_name,p.username FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id<>? ORDER BY u.created_at DESC LIMIT 500", (actor["id"],)).fetchall()])

    @app.patch("/api/v1/admin/users/<int:user_id>")
    @role_required("admin")
    def user_admin_update(user_id):
        payload = body_json(); db = get_db(); actor = current_user()
        target = db.execute("SELECT u.id,u.status,u.email,EXISTS(SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=u.id AND r.name='admin') AS is_admin FROM users u WHERE u.id=?", (user_id,)).fetchone()
        if not target: return api_error("ব্যবহারকারী পাওয়া যায়নি।", 404)
        if target["is_admin"] and user_id != actor["id"]:
            return api_error("মূল Admin account অন্য user-management endpoint থেকে পরিবর্তন করা যাবে না।", 403)
        status = payload.get("status")
        if status is not None:
            if status not in {"active", "suspended", "deleted"}: return api_error("স্ট্যাটাস সঠিক নয়।")
            if target["is_admin"] and status != "active": return api_error("মূল Admin account suspend বা delete করা যাবে না।", 403)
            if actor["id"] == user_id and status != "active": return api_error("নিজের Admin অ্যাকাউন্ট স্থগিত বা মুছে ফেলা যাবে না।", 400)
            target_email = target["email"]
            db.execute("UPDATE users SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?", (status, user_id))
            if status != "active": db.execute("UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=? AND revoked_at IS NULL", (user_id,))
            if status == "deleted":
                db.execute("INSERT INTO blocked_account_emails(email,status,reason,deleted_by,deleted_at,updated_by,updated_at) VALUES(?,'blocked','Account deleted by Admin',?,CURRENT_TIMESTAMP,?,CURRENT_TIMESTAMP) ON CONFLICT(email) DO UPDATE SET status='blocked',reason='Account deleted by Admin',deleted_by=excluded.deleted_by,deleted_at=CURRENT_TIMESTAMP,updated_by=excluded.updated_by,updated_at=CURRENT_TIMESTAMP", (target_email, actor["id"], actor["id"]))
            log_audit("user.status.changed", "user", user_id, {"status": status})
        role_name = payload.get("role")
        if role_name:
            if role_name not in {"reader", "creator", "moderator"}: return api_error("এই পেজ থেকে নতুন Admin Role তৈরি করা যাবে না। Role সঠিক নয়।")
            if target["is_admin"]: return api_error("মূল Admin Role পরিবর্তন করা যাবে না।", 403)
            role_row = db.execute("SELECT id FROM roles WHERE name=?", (role_name,)).fetchone()
            if not role_row: return api_error("Role পাওয়া যায়নি।", 404)
            db.execute("DELETE FROM user_roles WHERE user_id=?", (user_id,))
            db.execute("INSERT INTO user_roles(user_id,role_id) VALUES(?,?)", (user_id, role_row["id"]))
            log_audit("user.role.changed", "user", user_id, {"role": role_name})
        return api_ok(message="ব্যবহারকারীর অ্যাকাউন্ট আপডেট হয়েছে।")

    @app.delete("/api/v1/admin/users/<int:user_id>")
    @role_required("admin")
    def user_admin_delete(user_id):
        actor = current_user()
        if actor["id"] == user_id: return api_error("নিজের Admin অ্যাকাউন্ট মুছে ফেলা যাবে না।", 400)
        db = get_db()
        target = db.execute("SELECT u.email,EXISTS(SELECT 1 FROM user_roles ur JOIN roles r ON r.id=ur.role_id WHERE ur.user_id=u.id AND r.name='admin') AS is_admin FROM users u WHERE u.id=?", (user_id,)).fetchone()
        if not target: return api_error("ব্যবহারকারী পাওয়া যায়নি।", 404)
        if target["is_admin"]: return api_error("মূল Admin বা Admin Role-যুক্ত অ্যাকাউন্ট এই পেজ থেকে ডিলিট করা যাবে না।", 403)
        db.execute("UPDATE users SET status='deleted',updated_at=CURRENT_TIMESTAMP WHERE id=?", (user_id,))
        db.execute("UPDATE auth_sessions SET revoked_at=CURRENT_TIMESTAMP WHERE user_id=? AND revoked_at IS NULL", (user_id,))
        db.execute("INSERT INTO blocked_account_emails(email,status,reason,deleted_by,deleted_at,updated_by,updated_at) VALUES(?,'blocked','Account deleted by Admin',?,CURRENT_TIMESTAMP,?,CURRENT_TIMESTAMP) ON CONFLICT(email) DO UPDATE SET status='blocked',reason='Account deleted by Admin',deleted_by=excluded.deleted_by,deleted_at=CURRENT_TIMESTAMP,updated_by=excluded.updated_by,updated_at=CURRENT_TIMESTAMP", (target["email"], actor["id"], actor["id"]))
        log_audit("user.deleted", "user", user_id, {"email":target["email"]})
        return api_ok({"email":target["email"]},message="ব্যবহারকারীকে ডিলিট করা হয়েছে। তার Gmail এখন Admin অনুমতি না দেওয়া পর্যন্ত নতুন অ্যাকাউন্টে ব্যবহার করা যাবে না।")

    @app.delete("/api/v1/admin/articles/<int:article_id>")
    @role_required("admin")
    def admin_article_delete(article_id):
        db = get_db()
        row = db.execute("SELECT id FROM articles WHERE id=?", (article_id,)).fetchone()
        if not row: return api_error("আর্টিকেল পাওয়া যায়নি।", 404)
        db.execute("DELETE FROM articles WHERE id=?", (article_id,))
        log_audit("article.deleted", "article", article_id)
        return api_ok(message="আর্টিকেল মুছে ফেলা হয়েছে।")

    @app.patch("/api/v1/admin/articles/<int:article_id>/status")
    @role_required("admin")
    def admin_article_status(article_id):
        status = body_json().get("status")
        if status not in {"draft", "pending", "published", "archived", "rejected"}: return api_error("কনটেন্ট স্ট্যাটাস সঠিক নয়।")
        db = get_db(); cur = db.execute("UPDATE articles SET status=?,published_at=CASE WHEN ?='published' THEN COALESCE(published_at,CURRENT_TIMESTAMP) ELSE published_at END,updated_at=CURRENT_TIMESTAMP WHERE id=?", (status,status,article_id))
        if not cur.rowcount: return api_error("আর্টিকেল পাওয়া যায়নি।", 404)
        log_audit("article.status.changed", "article", article_id, {"status": status})
        return api_ok(message="আর্টিকেলের স্ট্যাটাস পরিবর্তন হয়েছে।")

    @app.delete("/api/v1/admin/videos/<int:video_id>")
    @role_required("admin")
    def admin_video_delete(video_id):
        db = get_db(); cur = db.execute("DELETE FROM videos WHERE id=?", (video_id,))
        if not cur.rowcount: return api_error("ভিডিও পাওয়া যায়নি।", 404)
        log_audit("video.deleted", "video", video_id)
        return api_ok(message="ভিডিও মুছে ফেলা হয়েছে।")

    @app.patch("/api/v1/admin/reports/<int:report_id>")
    @role_required("admin", "moderator")
    def admin_report_update(report_id):
        status = body_json().get("status")
        if status not in {"reviewed", "resolved", "dismissed"}: return api_error("রিপোর্ট স্ট্যাটাস সঠিক নয়।")
        db = get_db(); cur = db.execute("UPDATE reports SET status=? WHERE id=?", (status, report_id))
        if not cur.rowcount: return api_error("রিপোর্ট পাওয়া যায়নি।", 404)
        log_audit("report.status.changed", "report", report_id, {"status": status})
        return api_ok(message="রিপোর্টের অবস্থা আপডেট হয়েছে।")

    @app.post("/api/v1/admin/comments/<int:comment_id>/hide")
    @role_required("admin","moderator")
    def comment_hide(comment_id):
        get_db().execute("UPDATE comments SET status='hidden' WHERE id=?",(comment_id,))
        log_audit("comment.hidden","comment",comment_id)
        return api_ok(message="কমেন্ট লুকানো হয়েছে।")

    @app.post("/api/v1/reports")
    @api_login_required
    def report_create():
        payload = body_json(); user = current_user()
        target_type = str(payload.get("target_type", "article"))
        reason = str(payload.get("reason", "")).strip()[:500]
        try: target_id = int(payload.get("target_id"))
        except (TypeError, ValueError): return api_error("রিপোর্টের target সঠিক নয়।")
        if target_type not in {"article", "video", "comment", "user"} or not reason:
            return api_error("রিপোর্টের কারণ নির্বাচন বা লিখুন।")
        report_id = get_db().execute("INSERT INTO reports(reporter_id,target_type,target_id,reason) VALUES(?,?,?,?)", (user["id"], target_type, target_id, reason)).lastrowid
        log_audit("report.created", "report", report_id)
        return api_ok({"id": report_id}, 201, "রিপোর্ট জমা হয়েছে।")

    @app.post("/api/v1/contact")
    def contact_create():
        payload=body_json(); required=[str(payload.get(k," ")).strip() for k in ("name","email","subject","message")]
        if not all(required): return api_error("সব ঘর পূরণ করুন।")
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", required[1]): return api_error("সঠিক ইমেইল ঠিকানা দিন।")
        name,email,subject,message=required
        message_id=get_db().execute("INSERT INTO contact_messages(name,email,subject,message) VALUES(?,?,?,?)",(name[:120],email[:254],subject[:180],message[:8000])).lastrowid
        log_audit("contact.message.created","contact_message",message_id,{"email":email})
        return api_ok({"id":message_id},message="বার্তা পাঠানো হয়েছে। Admin Contact Inbox-এ জমা হয়েছে।")

    @app.get("/api/v1/admin/contact-messages")
    @role_required("admin")
    def admin_contact_messages_list():
        db=get_db(); rows=db.execute("SELECT * FROM contact_messages ORDER BY CASE status WHEN 'new' THEN 0 WHEN 'read' THEN 1 ELSE 2 END,created_at DESC LIMIT 300").fetchall()
        items=[]
        for row in rows:
            item=dict(row)
            item["replies"]=[dict(reply) for reply in db.execute("SELECT id,body,email_status,created_at FROM contact_replies WHERE message_id=? ORDER BY created_at",(row["id"],)).fetchall()]
            items.append(item)
        return api_ok(items)

    @app.post("/api/v1/support/tickets")
    @api_login_required
    def support_ticket_create():
        payload=body_json(); user=current_user(); subject=str(payload.get("subject"," ")).strip()[:180]; message=str(payload.get("message"," ")).strip()[:3000]
        if not subject or not message: return api_error("বিষয় ও বার্তা লিখুন।")
        ticket_id=get_db().execute("INSERT INTO support_tickets(user_id,subject,message) VALUES(?,?,?)",(user["id"],subject,message)).lastrowid
        return api_ok({"id":ticket_id},201,"সাপোর্ট টিকিট তৈরি হয়েছে।")

    @app.post("/api/v1/admin/backups")
    @role_required("admin")
    def backup_create():
        db=get_db(); source_path=Path(current_app.config["DATABASE_PATH"])
        target_dir=Path(current_app.instance_path) / "backups"; target_dir.mkdir(parents=True,exist_ok=True)
        key=f"tottho-{datetime.now().strftime('%Y%m%d-%H%M%S')}.sqlite3"; target=target_dir/key
        backup_conn=sqlite3.connect(str(target))
        db.backup(backup_conn)
        backup_conn.close()
        db.execute("INSERT INTO backup_records(storage_key,backup_type,status,verified_at) VALUES(?,'database','created',CURRENT_TIMESTAMP)",(str(target),))
        log_audit("backup.created","backup",key)
        return api_ok({"name":key},201,"ডেটাবেজ ব্যাকআপ তৈরি হয়েছে।")

    @app.post("/api/v1/admin/sitemap/rebuild")
    @role_required("admin")
    def sitemap_rebuild():
        job_id=get_db().execute("INSERT INTO sitemap_jobs(scope,status) VALUES('all','queued')").lastrowid
        log_audit("seo.sitemap.queued","sitemap_job",job_id)
        return api_ok({"job_id":job_id},202,"Sitemap rebuild queue-তে যোগ হয়েছে। v0.1.0-তে XML ফাইল জেনারেশন পরবর্তী patch-এ যুক্ত হবে।")


# ---------------------------------------------------------------------------
# Route registration
# ---------------------------------------------------------------------------

def register_routes(app):
    register_page_routes(app)
    register_auth_api(app)
    register_content_api(app)

    @app.post("/api/v1/language")
    def save_language_preference():
        language = str(body_json().get("language", ""))
        if language not in {"bn", "en"}:
            return api_error("ভাষা নির্বাচন সঠিক নয়।")
        response = api_ok({"language": language}, message="ভাষা পছন্দ সংরক্ষণ হয়েছে।")
        response_obj, status = response
        response_obj.set_cookie("tottho_language", language, max_age=60*60*24*365, httponly=False, samesite="Lax", secure=bool(current_app.config.get("SESSION_COOKIE_SECURE")))
        return response_obj, status

    @app.get("/api/v1/feed")
    def public_feed():
        kind = request.args.get("kind", "articles")
        try:
            offset = max(0, min(100000, int(request.args.get("offset", "0"))))
            limit = max(1, min(12, int(request.args.get("limit", "8"))))
            category_id = request.args.get("category_id", type=int)
            author_id = request.args.get("author_id", type=int)
        except (TypeError, ValueError):
            return api_error("Feed pagination value সঠিক নয়।")
        query = request.args.get("q", "").strip()[:120]
        sort = "popular" if request.args.get("sort") == "popular" else "newest"
        if kind == "videos":
            items = query_videos(limit, author_id=author_id, q=query or None, offset=offset)
            html_items = [render_template("partials/video_card.html", item=item) for item in items]
        elif kind == "creator-videos":
            if not author_id: return api_error("Creator ID প্রয়োজন।")
            items = query_videos(limit, author_id=author_id, offset=offset)
            html_items = [render_template("partials/video_card.html", item=item) for item in items]
        elif kind == "search-videos":
            items = query_videos(limit, q=query or None, offset=offset)
            html_items = [render_template("partials/video_card.html", item=item) for item in items]
        else:
            if kind == "category":
                if not category_id: return api_error("Category ID প্রয়োজন।")
                items = query_articles(limit, sort, category_id=category_id, offset=offset)
            elif kind == "creator-articles":
                if not author_id: return api_error("Creator ID প্রয়োজন।")
                items = query_articles(limit, sort, author_id=author_id, offset=offset)
            elif kind == "search-articles":
                items = query_articles(limit, sort, q=query or None, offset=offset)
            else:
                items = query_articles(limit, sort, offset=offset)
            html_items = [render_template("partials/article_card.html", item=item) for item in items]
        return api_ok({"html": "".join(html_items), "count": len(items), "has_more": len(items) == limit, "next_offset": offset + len(items)})

    @app.get("/media/<path:storage_key>")
    def serve_media(storage_key):
        # UUID-based keys only; never expose arbitrary filesystem paths.
        if not re.fullmatch(r"(?:(?:general|original|processed|profiles|site|articles|videos|thumbnails|temporary)/)?[a-f0-9]{32}\.(jpg|jpeg|png|webp|gif)", storage_key):
            abort(404)
        return send_from_directory(current_app.config["UPLOAD_FOLDER"], storage_key, conditional=True)

    @app.get("/health")
    def health():
        try:
            get_db().execute("SELECT 1").fetchone()
            return api_ok({"status": "ok", "database": "connected", "version": "0.1.0"})
        except sqlite3.Error:
            return api_error("Database connection failed.", 503, "DB_UNAVAILABLE")

    @app.get("/api/v1/page-map")
    def page_map():
        return api_ok([{k: p[k] for k in ("id","bn","en","module","path","group")} for p in PAGES])

    @app.get("/robots.txt")
    def robots_txt():
        from flask import Response
        body = "User-agent: *\nAllow: /\nDisallow: /admin/\nDisallow: /me/\nDisallow: /creator/dashboard\nSitemap: " + request.url_root.rstrip("/") + "/sitemap.xml\n"
        return Response(body, mimetype="text/plain")

    @app.get("/sitemap.xml")
    def sitemap_xml():
        from flask import Response
        host = request.url_root.rstrip("/")
        static_paths = [p["path"] for p in PAGES if p["group"] == "public" and "<" not in p["path"] and p["id"] not in (13,14,15,16,17,18,24)]
        urls = [f"<url><loc>{host}{path}</loc></url>" for path in static_paths]
        for row in get_db().execute("SELECT slug,updated_at FROM articles WHERE status='published'").fetchall():
            urls.append(f"<url><loc>{host}/article/{row['slug']}</loc></url>")
        for row in get_db().execute("SELECT slug FROM videos WHERE status='published'").fetchall():
            urls.append(f"<url><loc>{host}/video/{row['slug']}</loc></url>")
        xml='<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'+"".join(urls)+"</urlset>"
        return Response(xml, mimetype="application/xml")

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("error.html", code=403, title="অনুমতি নেই", message="এই পেজটি দেখার জন্য আপনার প্রয়োজনীয় অনুমতি নেই।", current_user=current_user()), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("error.html", code=404, title="পেজ পাওয়া যায়নি", message="আপনি যে ঠিকানাটি খুঁজছেন সেটি পাওয়া যায়নি।", current_user=current_user()), 404

    @app.errorhandler(413)
    def file_too_large(_error):
        return api_error("আপলোড ফাইলের আকার সীমা ছাড়িয়েছে।", 413, "FILE_TOO_LARGE")
