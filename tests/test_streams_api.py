import json
import re

import pytest

from tests.conftest import csrf_token, post_form


def add_stream(client, name):
    return post_form(
        client,
        "/dashboard",
        {"add_stream": name, "csrf_token": csrf_token(client, "/dashboard")},
    )


def test_create_stream_and_public_api(logged_in_client):
    assert add_stream(logged_in_client, "events").status_code == 302
    assert logged_in_client.get("/edit/events").status_code == 200
    response = logged_in_client.get("/api/v1/events")
    assert response.status_code == 200
    assert response.get_json() == []


def test_edit_saves_valid_json_and_rejects_invalid(logged_in_client):
    add_stream(logged_in_client, "events")
    response = post_form(
        logged_in_client,
        "/edit/events",
        {
            "data": json.dumps([{"title": "Gig", "date": "2026-01-01"}]),
            "csrf_token": csrf_token(logged_in_client, "/edit/events"),
        },
    )
    assert response.status_code == 200
    assert logged_in_client.get("/api/v1/events").get_json() == [
        {"title": "Gig", "date": "2026-01-01"}
    ]

    post_form(
        logged_in_client,
        "/edit/events",
        {
            "data": "[1, 2]",
            "csrf_token": csrf_token(logged_in_client, "/edit/events"),
        },
    )
    # Invalid shape must not overwrite the previously saved data.
    assert logged_in_client.get("/api/v1/events").get_json() == [
        {"title": "Gig", "date": "2026-01-01"}
    ]


def test_api_missing_stream_is_404_json(client):
    response = client.get("/api/v1/nope")
    assert response.status_code == 404
    assert response.get_json() == {"error": "Stream not found"}


def test_error_page_renders_for_unknown_url(client):
    response = client.get("/no-such-page")
    assert response.status_code == 404
    assert b"Back to Dashboard" in response.data


def regenerate_token(client):
    post_form(
        client,
        "/settings",
        {"regenerate_token": "1", "csrf_token": csrf_token(client, "/settings")},
    )
    html = client.get("/settings").get_data(as_text=True)
    match = re.search(r'id="api_access_token" value="([A-Za-z0-9_\-]+)"', html)
    assert match, "regenerated token was not shown once on settings page"
    return match.group(1)


def test_token_protected_stream_anonymous_access(app, logged_in_client):
    add_stream(logged_in_client, "secret")
    post_form(
        logged_in_client,
        "/edit/secret",
        {
            "data": json.dumps({"access_token_required": True, "items": []}),
            "csrf_token": csrf_token(logged_in_client, "/edit/secret"),
        },
    )
    # The API always requires the Bearer token, even for a logged-in admin.
    assert logged_in_client.get("/api/v1/secret").status_code == 401
    token = regenerate_token(logged_in_client)

    anon = app.test_client()
    anon.environ_base.update({"wsgi.url_scheme": "https", "HTTP_HOST": "localhost"})
    assert anon.get("/api/v1/secret").status_code == 401
    assert (
        anon.get(
            "/api/v1/secret", headers={"Authorization": "Bearer wrong-token"}
        ).status_code
        == 403
    )
    response = anon.get("/api/v1/secret", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert response.get_json() == {"access_token_required": True, "items": []}
