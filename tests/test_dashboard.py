import cms.config
from tests.conftest import csrf_token, post_form
from tests.test_streams_api import add_stream
from tests.test_traversal_uploads import upload


def test_index_redirects_by_login_state(anon_client, logged_in_client):
    assert anon_client.get("/").headers["Location"] == "/login"
    assert logged_in_client.get("/").headers["Location"] == "/dashboard"


def test_add_stream_rejects_invalid_and_duplicate_names(logged_in_client):
    add_stream(logged_in_client, "!!")  # secure_filename -> ""
    add_stream(logged_in_client, "a..b")  # invalid stream name
    assert logged_in_client.get("/api/v1/events").status_code == 404
    assert add_stream(logged_in_client, "events").status_code == 302
    assert add_stream(logged_in_client, "events").status_code == 302
    assert logged_in_client.get("/api/v1/events").status_code == 200


def test_remove_stream_deletes_json_and_uploads(logged_in_client):
    add_stream(logged_in_client, "events")
    upload(logged_in_client, "events", "photo.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    response = post_form(
        logged_in_client,
        "/dashboard",
        {
            "remove_stream": "events",
            "csrf_token": csrf_token(logged_in_client, "/dashboard"),
        },
    )
    assert response.status_code == 302
    assert logged_in_client.get("/api/v1/events").status_code == 404
    assert not (cms.config.UPLOAD_FOLDER / "events").exists()


def test_rename_stream_moves_json_and_uploads(logged_in_client):
    add_stream(logged_in_client, "old")
    upload(logged_in_client, "old", "photo.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    response = post_form(
        logged_in_client,
        "/dashboard",
        {
            "rename_stream": "old",
            "new_stream_name": "new",
            "csrf_token": csrf_token(logged_in_client, "/dashboard"),
        },
    )
    assert response.status_code == 302
    assert logged_in_client.get("/api/v1/old").status_code == 404
    assert logged_in_client.get("/api/v1/new").status_code == 200
    assert logged_in_client.get("/uploads/new/photo.png").status_code == 200


def test_rename_stream_rejects_invalid_and_missing(logged_in_client):
    add_stream(logged_in_client, "events")
    for old, new in [("missing", "new"), ("events", "a..b"), ("events", "events")]:
        response = post_form(
            logged_in_client,
            "/dashboard",
            {
                "rename_stream": old,
                "new_stream_name": new,
                "csrf_token": csrf_token(logged_in_client, "/dashboard"),
            },
        )
        assert response.status_code == 302
    assert logged_in_client.get("/api/v1/events").status_code == 200


def test_dashboard_shows_upload_counts_and_orphan_stream(logged_in_client):
    add_stream(logged_in_client, "events")
    upload(logged_in_client, "events", "photo.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    response = logged_in_client.get("/dashboard")
    assert response.status_code == 200
    assert b"1" in response.data
    # A JSON file with no upload folder yet must not break the dashboard.
    (cms.config.DATA_DIR / "orphan.json").write_text("[]")
    assert logged_in_client.get("/dashboard").status_code == 200


def test_edit_requires_login_and_valid_stream(anon_client, logged_in_client):
    assert anon_client.get("/edit/events").headers["Location"] == "/login"
    assert logged_in_client.get("/edit/a..b").status_code == 404


def test_edit_invalid_json_preserves_existing_data(logged_in_client):
    add_stream(logged_in_client, "events")
    post_form(
        logged_in_client,
        "/edit/events",
        {
            "data": '[{"title": "Gig"}]',
            "csrf_token": csrf_token(logged_in_client, "/edit/events"),
        },
    )
    post_form(
        logged_in_client,
        "/edit/events",
        {
            "data": "{not json",
            "csrf_token": csrf_token(logged_in_client, "/edit/events"),
        },
    )
    assert logged_in_client.get("/api/v1/events").get_json() == [{"title": "Gig"}]
