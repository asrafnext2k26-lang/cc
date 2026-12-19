import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("page_registry", ROOT / "app" / "page_registry.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_exactly_93_pages():
    assert len(MODULE.PAGES) == 93
    assert {p["id"] for p in MODULE.PAGES} == set(range(1, 94))


def test_unique_canonical_routes():
    routes = [p["path"] for p in MODULE.PAGES]
    assert len(routes) == len(set(routes)) == 93


def test_expected_group_totals():
    totals = {g: sum(1 for p in MODULE.PAGES if p["group"] == g) for g in ("public", "user", "creator", "admin")}
    assert totals == {"public": 25, "user": 13, "creator": 8, "admin": 47}


def test_dynamic_templates_are_reusable():
    paths = {p["id"]: p["path"] for p in MODULE.PAGES}
    assert paths[3] == "/category/<slug>"
    assert paths[8] == "/article/<slug>"
    assert paths[9] == "/video/<slug>"
    assert paths[10] == "/creator/<username>"
    assert paths[53] == "/admin/users/<int:user_id>"
    assert paths[90] == "/admin/deleted-accounts"
    assert paths[91] == "/admin/contact-inbox"
    assert paths[92] == "/admin/subcategories"
    assert paths[93] == "/admin/staff-access"
