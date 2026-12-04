from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from backend.main import COLLECTIONS, create_app


@pytest.fixture
def client(tmp_path) -> Iterator[TestClient]:
    application = create_app(
        data_dir=tmp_path,
        admin_username="admin",
        admin_password="SafeLocalTestPassword123!",
    )
    with TestClient(application) as test_client:
        yield test_client


def sign_in(client: TestClient) -> str:
    csrf = client.get("/api/admin/csrf").json()["csrf_token"]
    response = client.post(
        "/api/admin/login",
        headers={"X-CSRF-Token": csrf},
        json={"username": "admin", "password": "SafeLocalTestPassword123!"},
    )
    assert response.status_code == 200
    return response.cookies["cms_csrf"]


def valid_service(slug: str = "test-service") -> dict[str, object]:
    return {
        "slug": slug,
        "title": "Test service",
        "data": {
            "category": "Web Development",
            "title": "Test service",
            "description": "A test description for this service.",
            "icon": "✎",
            "link": "See Pricing",
            "href": "#pricing",
        },
        "published": True,
        "sort_order": 10,
    }


def test_public_content_contains_all_seeded_collections(client: TestClient) -> None:
    assert client.get("/").status_code == 200
    assert client.get("/admin").status_code == 200
    response = client.get("/api/content")

    assert response.status_code == 200
    content = response.json()
    assert set(content) == set(COLLECTIONS)
    assert content["profile"]["first_name"] == "Raghav"
    assert len(content["services"]) == 4
    assert len(content["projects"]) == 6
    assert "password_hash" not in response.text


def test_database_initializes_when_app_starts(tmp_path) -> None:
    application = create_app(
        data_dir=tmp_path,
        admin_username="admin",
        admin_password="SafeLocalTestPassword123!",
    )
    database_path = tmp_path / "portfolio.sqlite3"

    assert not database_path.exists()
    with TestClient(application) as test_client:
        assert test_client.get("/api/content").status_code == 200
    assert database_path.exists()


def test_admin_login_requires_csrf_and_protects_content(client: TestClient) -> None:
    assert client.get("/api/admin/content/services").status_code == 401
    assert client.post(
        "/api/admin/login",
        json={"username": "admin", "password": "SafeLocalTestPassword123!"},
    ).status_code == 403

    csrf = client.get("/api/admin/csrf").json()["csrf_token"]
    bad_login = client.post(
        "/api/admin/login",
        headers={"X-CSRF-Token": csrf},
        json={"username": "admin", "password": "incorrect password"},
    )
    assert bad_login.status_code == 401

    new_csrf = client.get("/api/admin/csrf").json()["csrf_token"]
    login = client.post(
        "/api/admin/login",
        headers={"X-CSRF-Token": new_csrf},
        json={"username": "admin", "password": "SafeLocalTestPassword123!"},
    )
    assert login.status_code == 200
    assert login.json()["csrf_token"] == login.cookies["cms_csrf"]
    assert login.cookies.get("cms_session")
    assert login.headers["set-cookie"].lower().find("httponly") >= 0
    assert client.get("/api/admin/content/services").status_code == 200


def test_admin_can_create_update_publish_and_delete_content(client: TestClient) -> None:
    csrf = sign_in(client)
    headers = {"X-CSRF-Token": csrf}

    created = client.post(
        "/api/admin/content/services",
        headers=headers,
        json=valid_service(),
    )
    assert created.status_code == 201
    item_id = created.json()["id"]
    public = client.get("/api/content").json()
    assert any(item["title"] == "Test service" for item in public["services"])

    updated_data = valid_service()
    updated_data["title"] = "Updated service"
    updated_data["data"]["title"] = "Updated service"
    updated_data["published"] = False
    updated = client.put(
        f"/api/admin/content/services/{item_id}",
        headers=headers,
        json=updated_data,
    )
    assert updated.status_code == 200
    assert updated.json()["title"] == "Updated service"
    assert all(item["title"] != "Updated service" for item in client.get("/api/content").json()["services"])

    deleted = client.delete(f"/api/admin/content/services/{item_id}", headers=headers)
    assert deleted.status_code == 204
    assert client.put(
        f"/api/admin/content/services/{item_id}",
        headers=headers,
        json=valid_service(),
    ).status_code == 404


def test_admin_password_change_revokes_existing_session(client: TestClient) -> None:
    csrf = sign_in(client)
    changed = client.post(
        "/api/admin/password",
        headers={"X-CSRF-Token": csrf},
        json={
            "current_password": "SafeLocalTestPassword123!",
            "new_password": "NewSafeLocalPassword456!",
        },
    )
    assert changed.status_code == 200
    assert client.get("/api/admin/content/services").status_code == 401

    csrf = client.get("/api/admin/csrf").json()["csrf_token"]
    assert client.post(
        "/api/admin/login",
        headers={"X-CSRF-Token": csrf},
        json={"username": "admin", "password": "SafeLocalTestPassword123!"},
    ).status_code == 401

    csrf = client.get("/api/admin/csrf").json()["csrf_token"]
    assert client.post(
        "/api/admin/login",
        headers={"X-CSRF-Token": csrf},
        json={"username": "admin", "password": "NewSafeLocalPassword456!"},
    ).status_code == 200


def test_content_validation_rejects_bad_links_and_profile_removal(client: TestClient) -> None:
    csrf = sign_in(client)
    headers = {"X-CSRF-Token": csrf}
    bad_link = valid_service()
    bad_link["data"]["href"] = "javascript:alert(1)"
    assert client.post(
        "/api/admin/content/services",
        headers=headers,
        json=bad_link,
    ).status_code == 422

    profile_item = client.get("/api/admin/content/profile").json()[0]
    assert client.delete(
        f"/api/admin/content/profile/{profile_item['id']}",
        headers=headers,
    ).status_code == 409
    profile = {
        key: profile_item[key]
        for key in ("slug", "title", "data", "published", "sort_order")
    }
    profile["published"] = False
    assert client.put(
        f"/api/admin/content/profile/{profile_item['id']}",
        headers=headers,
        json=profile,
    ).status_code == 409


def test_contact_messages_are_validated_and_private(client: TestClient) -> None:
    payload = {
        "name": "A User",
        "email": "user@example.com",
        "subject": "Portfolio enquiry",
        "message": "I would like to discuss a project.",
    }
    submission = client.post("/api/contact", json=payload)
    assert submission.status_code == 201
    assert client.post("/api/contact", json={**payload, "email": "not-an-email"}).status_code == 422
    assert client.post(
        "/api/contact",
        headers={"Origin": "https://attacker.example"},
        json=payload,
    ).status_code == 403
    assert client.get("/api/admin/messages").status_code == 401

    csrf = sign_in(client)
    messages = client.get("/api/admin/messages").json()
    assert len(messages) == 1
    assert messages[0]["email"] == payload["email"]
    assert client.get("/api/content").text.find(payload["email"]) == -1
    assert client.patch(
        f"/api/admin/messages/{messages[0]['id']}",
        headers={"X-CSRF-Token": csrf},
        json={"is_read": True},
    ).json()["is_read"] is True
    assert client.delete(
        f"/api/admin/messages/{messages[0]['id']}",
        headers={"X-CSRF-Token": csrf},
    ).status_code == 204


def test_honeypot_and_contact_rate_limit(client: TestClient) -> None:
    payload = {
        "name": "A User",
        "email": "user@example.com",
        "subject": "Portfolio enquiry",
        "message": "I would like to discuss a project.",
    }
    assert client.post("/api/contact", json={**payload, "website": "spam"}).status_code == 201
    assert client.get("/api/admin/messages").status_code == 401
    for _ in range(5):
        assert client.post("/api/contact", json=payload).status_code == 201
    assert client.post("/api/contact", json=payload).status_code == 429
