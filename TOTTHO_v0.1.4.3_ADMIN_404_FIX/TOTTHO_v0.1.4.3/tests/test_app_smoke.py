"""Run after installing requirements: pytest -q"""
import pytest

flask = pytest.importorskip("flask")
from app import create_app


@pytest.fixture()
def app(tmp_path):
    return create_app({
        "TESTING": True,
        "DEBUG": False,
        "SECRET_KEY": "unit-test-secret-that-is-not-used-in-production",
        "DATABASE_PATH": str(tmp_path / "test.sqlite3"),
        "UPLOAD_FOLDER": str(tmp_path / "uploads"),
        "DEV_SHOW_OTP": True,
    })


def test_health_route(app):
    response = app.test_client().get("/health")
    assert response.status_code == 200
    assert response.get_json()["data"]["status"] == "ok"


def test_page_map_has_93_entries(app):
    response = app.test_client().get("/api/v1/page-map")
    assert response.status_code == 200
    assert len(response.get_json()["data"]) == 93


def test_public_pages_render(app):
    client = app.test_client()
    for path in ("/", "/topics", "/popular", "/free", "/videos", "/login", "/signup", "/about", "/contact"):
        response = client.get(path)
        assert response.status_code == 200, (path, response.status_code)


def test_static_assets_are_served(app):
    response = app.test_client().get("/static/css/app.css")
    assert response.status_code == 200
    assert response.data


def test_private_area_redirects_to_login(app):
    response = app.test_client().get("/me")
    assert response.status_code in (301, 302)


def test_unknown_route_renders_a_real_404_page_without_template_error(app):
    response = app.test_client().get("/this-route-does-not-exist")
    assert response.status_code == 404
    body = response.get_data(as_text=True)
    assert "404" in body
    assert "UndefinedError" not in body
    assert "data.nav_items" not in body


def test_hidden_admin_bootstrap_route_is_registered(app):
    client = app.test_client()
    response = client.get(app.config["ADMIN_BASE_PATH"])
    assert response.status_code == 200


def test_hidden_admin_bootstrap_accepts_ipv4_mapped_loopback(app):
    client = app.test_client()
    response = client.get(
        app.config["ADMIN_BASE_PATH"],
        environ_overrides={"REMOTE_ADDR": "::ffff:127.0.0.1"},
    )
    assert response.status_code == 200
