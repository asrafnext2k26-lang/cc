"""Regression checks for the language, social and feed additions."""
import pytest

flask = pytest.importorskip("flask")
from app import create_app
from app.routes import normalise_social_url, social_platform


@pytest.fixture()
def feature_app(tmp_path):
    return create_app({
        "TESTING": True,
        "DEBUG": False,
        "SECRET_KEY": "tottho-test-secret-key-for-feature-tests-only",
        "DATABASE_PATH": str(tmp_path / "features.sqlite3"),
        "UPLOAD_FOLDER": str(tmp_path / "uploads"),
        "DEV_SHOW_OTP": True,
    })


def test_first_visit_language_prompt_and_saved_preference(feature_app):
    client = feature_app.test_client()
    first_page = client.get("/")
    assert first_page.status_code == 200
    assert b"data-language-first" in first_page.data
    with client.session_transaction() as state:
        csrf = state["csrf_token"]
    response = client.post(
        "/api/v1/language",
        json={"language": "en"},
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 200
    assert any("tottho_language=en" in header for header in response.headers.getlist("Set-Cookie"))
    second_page = client.get("/")
    assert b"data-language-first" in second_page.data
    # A chosen cookie hides the first-visit layer.
    assert b"data-language-first hidden" in second_page.data


def test_feed_endpoint_is_paginated(feature_app):
    response = feature_app.test_client().get("/api/v1/feed?kind=articles&offset=0&limit=8")
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert data["count"] == 0
    assert data["has_more"] is False
    assert data["next_offset"] == 0


def test_social_url_domain_maps_to_local_icon_platform():
    assert normalise_social_url("youtube.com/@mychannel") == "https://youtube.com/@mychannel"
    assert social_platform("https://www.youtube.com/@mychannel") == "youtube"
    assert social_platform("https://youtu.be/example") == "youtube"
    assert social_platform("https://instagram.com/example") == "instagram"
    assert normalise_social_url("javascript:alert(1)") == ""
    assert normalise_social_url("http://example.com") == ""


def test_translation_disabled_does_not_poison_future_translation_cache(feature_app, monkeypatch):
    import app.translation_service as translation

    with feature_app.app_context():
        original_config = translation._translation_config
        monkeypatch.setattr(translation, "_translation_config", lambda: {"provider": "none", "endpoint": "", "api_key": ""})
        untranslated = translation.translate_fields("article", 9001, {"title": "English title"}, "bn")
        assert untranslated["title"] == "English title"
        assert feature_app.extensions is not None

        calls = []
        monkeypatch.setattr(translation, "_translation_config", lambda: {"provider": "google", "endpoint": "", "api_key": "test"})
        monkeypatch.setattr(translation, "_call_provider", lambda texts, source, target, is_html, cfg: calls.append(list(texts)) or ["বাংলা শিরোনাম" for _ in texts])
        translated = translation.translate_fields("article", 9001, {"title": "English title"}, "bn")
        cached = translation.translate_fields("article", 9001, {"title": "English title"}, "bn")
        assert translated["title"] == "বাংলা শিরোনাম"
        assert cached["title"] == "বাংলা শিরোনাম"
        assert len(calls) == 1
        monkeypatch.setattr(translation, "_translation_config", original_config)
