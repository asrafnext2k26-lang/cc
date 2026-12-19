from __future__ import annotations

import hashlib
import json
import logging
import re
import urllib.parse
import urllib.request
from html import unescape

from flask import current_app

from .db import get_db

BANGLA_RE = re.compile(r"[\u0980-\u09FF]")


def detect_source_language(value: str) -> str:
    text = str(value or "")
    bangla = len(BANGLA_RE.findall(text))
    latin = len(re.findall(r"[A-Za-z]", text))
    return "bn" if bangla >= max(1, latin * 0.15) else "en"


def _translation_config():
    from .admin_features import _get_runtime
    nonsecret, secret = _get_runtime()
    return {
        "provider": str(nonsecret.get("TRANSLATION_PROVIDER", "none")).lower(),
        "endpoint": str(nonsecret.get("TRANSLATION_ENDPOINT", "")).strip(),
        "api_key": str(secret.get("TRANSLATION_API_KEY", "")),
    }


def _call_provider(texts: list[str], source: str, target: str, is_html: bool, cfg: dict) -> list[str]:
    if len(texts) > 100:
        translated = []
        for start in range(0, len(texts), 100):
            translated.extend(_call_provider(texts[start:start + 100], source, target, is_html, cfg))
        return translated
    provider = cfg["provider"]
    if provider == "google":
        if not cfg["api_key"]:
            raise RuntimeError("Google Translation API Key সেট করা হয়নি।")
        endpoint = "https://translation.googleapis.com/language/translate/v2"
        body = json.dumps({"q": texts, "source": source, "target": target, "format": "html" if is_html else "text"}, ensure_ascii=False).encode("utf-8")
        url = endpoint + "?" + urllib.parse.urlencode({"key": cfg["api_key"]})
        request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
        values = [item.get("translatedText", "") for item in payload.get("data", {}).get("translations", [])]
    elif provider == "libretranslate":
        endpoint = cfg["endpoint"]
        if not endpoint:
            raise RuntimeError("LibreTranslate Endpoint সেট করা হয়নি।")
        body_obj = {"q": texts if len(texts) > 1 else texts[0], "source": source, "target": target, "format": "html" if is_html else "text"}
        if cfg["api_key"]:
            body_obj["api_key"] = cfg["api_key"]
        body = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(endpoint, data=body, headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
        # LibreTranslate returns one object for a single string, but returns
        # an array of {"translatedText": ...} objects for batched q values.
        if isinstance(payload, list):
            values = [item.get("translatedText", "") if isinstance(item, dict) else "" for item in payload]
        elif isinstance(payload, dict):
            translated = payload.get("translatedText", "")
            values = translated if isinstance(translated, list) else [translated]
        else:
            values = []
    else:
        raise RuntimeError("Translation Provider চালু করা হয়নি।")
    if len(values) != len(texts) or not all(isinstance(value, str) and value for value in values):
        raise RuntimeError("Translation provider থেকে অসম্পূর্ণ উত্তর এসেছে।")
    return [unescape(value) if is_html else value for value in values]


def translate_fields(entity_type: str, entity_id: int, fields: dict[str, str], target_language: str) -> dict[str, str]:
    """Translate/cache a group of text fields without ever modifying original content."""
    target = "en" if target_language == "en" else "bn"
    if not fields:
        return {}
    db = get_db()
    cfg = _translation_config()
    results = {key: str(value or "") for key, value in fields.items()}
    if cfg["provider"] not in {"google", "libretranslate"}:
        return results
    groups: dict[tuple[str, bool], list[tuple[str, str, str]]] = {}
    for key, raw_value in fields.items():
        value = str(raw_value or "")
        if not value.strip() or len(value) > 50000:
            continue
        is_html = key.endswith("_html")
        source = detect_source_language(re.sub(r"<[^>]*>", " ", value) if is_html else value)
        if source == target:
            continue
        source_hash = hashlib.sha256(value.encode("utf-8")).hexdigest()
        cached = db.execute(
            "SELECT translated_text,source_hash FROM content_translations WHERE entity_type=? AND entity_id=? AND field_key=? AND target_language=?",
            (entity_type, int(entity_id), key, target),
        ).fetchone()
        if cached and cached["source_hash"] == source_hash:
            results[key] = cached["translated_text"]
            continue
        groups.setdefault((source, is_html), []).append((key, value, source_hash))
    for (source, is_html), pending in groups.items():
        try:
            translated_values = _call_provider([item[1] for item in pending], source, target, is_html, cfg)
            provider = cfg["provider"]
            for (field_key, original, source_hash), translated in zip(pending, translated_values):
                results[field_key] = translated
                db.execute(
                    "INSERT INTO content_translations(entity_type,entity_id,field_key,source_hash,target_language,translated_text,provider) VALUES(?,?,?,?,?,?,?) "
                    "ON CONFLICT(entity_type,entity_id,field_key,target_language) DO UPDATE SET source_hash=excluded.source_hash,translated_text=excluded.translated_text,provider=excluded.provider,updated_at=CURRENT_TIMESTAMP",
                    (entity_type, int(entity_id), field_key, source_hash, target, translated, provider),
                )
        except Exception as exc:
            current_app.logger.warning("Automatic translation failed for %s/%s: %s", entity_type, entity_id, exc)
    return results


def translate_many(entity_type: str, items: list[dict], field_names: tuple[str, ...], target_language: str) -> list[dict]:
    """Batch translate list-card fields to avoid one provider request per card."""
    target = "en" if target_language == "en" else "bn"
    output = [dict(item) for item in items]
    cfg = _translation_config()
    if cfg["provider"] not in {"google", "libretranslate"}:
        return output
    db = get_db()
    groups: dict[tuple[str, bool], list[tuple[int, str, str, str]]] = {}
    for index, item in enumerate(output):
        try:
            entity_id = int(item["id"])
        except (KeyError, TypeError, ValueError):
            continue
        for field_key in field_names:
            value = str(item.get(field_key) or "")
            if not value.strip() or len(value) > 50000:
                continue
            is_html = field_key.endswith("_html")
            source = detect_source_language(re.sub(r"<[^>]*>", " ", value) if is_html else value)
            if source == target:
                continue
            source_hash = hashlib.sha256(value.encode("utf-8")).hexdigest()
            cached = db.execute(
                "SELECT translated_text,source_hash FROM content_translations WHERE entity_type=? AND entity_id=? AND field_key=? AND target_language=?",
                (entity_type, entity_id, field_key, target),
            ).fetchone()
            if cached and cached["source_hash"] == source_hash:
                output[index][field_key] = cached["translated_text"]
                continue
            groups.setdefault((source, is_html), []).append((index, field_key, value, source_hash))
    for (source, is_html), pending in groups.items():
        try:
            translated_values = _call_provider([item[2] for item in pending], source, target, is_html, cfg)
            for (index, field_key, original, source_hash), translated in zip(pending, translated_values):
                entity_id = int(output[index]["id"])
                output[index][field_key] = translated
                db.execute(
                    "INSERT INTO content_translations(entity_type,entity_id,field_key,source_hash,target_language,translated_text,provider) VALUES(?,?,?,?,?,?,?) "
                    "ON CONFLICT(entity_type,entity_id,field_key,target_language) DO UPDATE SET source_hash=excluded.source_hash,translated_text=excluded.translated_text,provider=excluded.provider,updated_at=CURRENT_TIMESTAMP",
                    (entity_type, entity_id, field_key, source_hash, target, translated, cfg["provider"]),
                )
        except Exception as exc:
            current_app.logger.warning("Batch translation failed for %s: %s", entity_type, exc)
    return output
