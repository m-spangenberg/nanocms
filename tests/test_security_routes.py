import json

import pytest

import cms
import cms.config
import cms.routes
from tests.conftest import NEW_PASSWORD, csrf_token, login, make_client, post_form
from tests.test_settings import settings_post
from tests.test_streams_api import add_stream, regenerate_token
from tests.test_traversal_uploads import PNG_BYTES, upload

PNG = PNG_BYTES


def delete_post(client, stream, filename, csrf_path=None):
    return post_form(
        client,
        f"/uploads/{stream}/{filename}/delete",
        {"csrf_token": csrf_token(client, csrf_path or f"/edit/{stream}")},
    )


# --- set-password / login edge cases -------------------------------------


def test_set_password_requires_first_login_gate(anon_client, logged_in_client):
    assert anon_client.get("/set-password").headers["Location"] == "/login"
    # After a completed password change the gate no longer applies.
    assert logged_in_client.get("/set-password").headers["Location"] == "/login"


def test_set_password_rejects_short_and_mismatched(client):
    first_password = cms.config.FIRST_START_FILE.read_text().strip()
    assert login(client, first_password).headers["Location"] == "/set-password"
    short = post_form(
        client,
        "/set-password",
        {
            "new_password": "short",
            "confirm_password": "short",
            "csrf_token": csrf_token(client, "/set-password"),
        },
    )
    assert short.status_code == 200
    assert b"at least 8" in short.data
    mismatch = post_form(
        client,
        "/set-password",
        {
            "new_password": NEW_PASSWORD,
            "confirm_password": "different123",
            "csrf_token": csrf_token(client, "/set-password"),
        },
    )
    assert mismatch.status_code == 200
    assert b"do not match" in mismatch.data
    # Still gated, and a valid change still works afterwards.
    assert client.get("/dashboard").headers["Location"] == "/set-password"


def test_login_without_password_file_is_invalid(client, tmp_path, monkeypatch):
    monkeypatch.setattr(cms.routes, "PASSWORD_HASH_FILE", tmp_path / "missing.txt")
    response = login(client, "whatever123")
    assert response.status_code == 200
    assert b"Invalid credentials" in response.data


# --- dashboard storage-error branches -------------------------------------


def test_add_stream_storage_error_redirects(logged_in_client, monkeypatch):
    def boom(stream):
        raise ValueError("escape")

    monkeypatch.setattr(cms.routes, "get_stream_json_path", boom)
    response = post_form(
        logged_in_client,
        "/dashboard",
        {
            "add_stream": "events",
            "csrf_token": csrf_token(logged_in_client, "/dashboard"),
        },
    )
    assert response.status_code == 302


def test_rename_invalid_old_name_keeps_stream(logged_in_client):
    add_stream(logged_in_client, "events")
    response = post_form(
        logged_in_client,
        "/dashboard",
        {
            "rename_stream": "a..b",
            "new_stream_name": "new",
            "csrf_token": csrf_token(logged_in_client, "/dashboard"),
        },
    )
    assert response.status_code == 302
    assert logged_in_client.get("/api/v1/events").status_code == 200


def test_rename_rejects_existing_upload_folder(logged_in_client):
    add_stream(logged_in_client, "events")
    (cms.config.UPLOAD_FOLDER / "new").mkdir(parents=True, exist_ok=True)
    post_form(
        logged_in_client,
        "/dashboard",
        {
            "rename_stream": "events",
            "new_stream_name": "new",
            "csrf_token": csrf_token(logged_in_client, "/dashboard"),
        },
    )
    assert logged_in_client.get("/api/v1/events").status_code == 200
    assert logged_in_client.get("/api/v1/new").status_code == 404


def test_dashboard_tolerates_invalid_stream_name(logged_in_client, monkeypatch):
    monkeypatch.setattr(cms.routes, "get_streams", lambda: ["bad..name"])
    assert logged_in_client.get("/dashboard").status_code == 200


# --- API error / HTTPS branches -------------------------------------------


def test_api_invalid_stream_and_corrupt_json(anon_client, logged_in_client):
    response = anon_client.get("/api/v1/a..b")
    assert response.status_code == 400
    assert response.get_json() == {"error": "Invalid stream path"}

    add_stream(logged_in_client, "events")
    (cms.config.DATA_DIR / "events.json").write_text("{not json")
    response = anon_client.get("/api/v1/events")
    assert response.status_code == 500
    assert response.get_json() == {"error": "Stream data is not valid JSON"}


def _make_token_required_stream(client, name="secret"):
    add_stream(client, name)
    post_form(
        client,
        f"/edit/{name}",
        {
            "data": json.dumps({"access_token_required": True, "items": []}),
            "csrf_token": csrf_token(client, f"/edit/{name}"),
        },
    )


def test_token_protected_api_requires_https(app, logged_in_client):
    _make_token_required_stream(logged_in_client)
    http_client = make_client(app, scheme="http")
    # Flask's EnvironBuilder defaults to PREFERRED_URL_SCHEME (https);
    # url_scheme is the per-request override that actually makes it http.
    response = http_client.get("/api/v1/secret", url_scheme="http")
    assert response.status_code == 403
    assert response.get_json() == {
        "error": "HTTPS required for token-protected streams"
    }


def test_token_protected_upload_https_and_token_flow(app, logged_in_client):
    _make_token_required_stream(logged_in_client)
    assert upload(logged_in_client, "secret", "photo.png", PNG).status_code == 200

    http_client = make_client(app, scheme="http")
    assert (
        http_client.get("/uploads/secret/photo.png", url_scheme="http").status_code
        == 403
    )

    anon = make_client(app)
    assert anon.get("/uploads/secret/photo.png").status_code == 401
    assert (
        anon.get(
            "/uploads/secret/photo.png",
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 403
    )
    token = regenerate_token(logged_in_client)
    response = anon.get(
        "/uploads/secret/photo.png", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    assert response.data == PNG


def test_uploaded_file_invalid_stream_and_corrupt_stream_data(
    anon_client, logged_in_client
):
    assert logged_in_client.get("/uploads/a..b/photo.png").status_code == 400

    add_stream(logged_in_client, "events")
    upload_dir = cms.config.UPLOAD_FOLDER / "events"
    upload_dir.mkdir(parents=True, exist_ok=True)
    (upload_dir / "photo.png").write_bytes(PNG)
    (cms.config.DATA_DIR / "events.json").write_text("{not json")
    # Unreadable stream metadata falls back to treating the file as public.
    assert anon_client.get("/uploads/events/photo.png").status_code == 200


# --- upload serving: X-Sendfile / attachment -------------------------------


def test_uploaded_file_xsendfile_and_attachment(app, logged_in_client):
    add_stream(logged_in_client, "events")
    upload(logged_in_client, "events", "photo.png", PNG)
    app.config["USE_X_SENDFILE"] = True
    response = logged_in_client.get("/uploads/events/photo.png")
    assert response.headers["X-Sendfile"].endswith("photo.png")
    assert response.headers["X-LiteSpeed-Location"].endswith("photo.png")
    app.config["USE_X_SENDFILE"] = False

    settings_post(
        logged_in_client,
        {
            "allowed_cors_origins": "*",
            "max_content_length": "10",
            "max_json_size": "1",
            "allowed_extensions": "png, txt",
        },
    )
    assert upload(logged_in_client, "events", "notes.txt", b"hello").status_code == 200
    response = logged_in_client.get("/uploads/events/notes.txt")
    assert "attachment" in response.headers.get("Content-Disposition", "")


# --- delete uploaded file ---------------------------------------------------


def test_delete_uploaded_file_flows(anon_client, logged_in_client):
    # Unauthenticated: redirected to login before any file handling.
    response = delete_post(anon_client, "events", "photo.png", csrf_path="/login")
    assert response.headers["Location"] == "/login"

    add_stream(logged_in_client, "events")
    # Invalid stream name.
    response = delete_post(
        logged_in_client, "a..b", "photo.png", csrf_path="/dashboard"
    )
    assert response.headers["Location"] == "/dashboard"
    # Invalid filename.
    response = delete_post(logged_in_client, "events", "evil.html")
    assert response.headers["Location"] == "/edit/events"
    # Missing file.
    response = delete_post(logged_in_client, "events", "missing.png")
    assert response.headers["Location"] == "/edit/events"
    # Success.
    upload(logged_in_client, "events", "photo.png", PNG)
    response = delete_post(logged_in_client, "events", "photo.png")
    assert response.headers["Location"] == "/edit/events"
    assert logged_in_client.get("/uploads/events/photo.png").status_code == 404


# --- password form branches -------------------------------------------------


def test_password_change_short_mismatch_and_success(logged_in_client):
    base = {"change_password": "1", "current_password": NEW_PASSWORD}
    assert (
        settings_post(
            logged_in_client,
            {**base, "new_password": "short", "confirm_password": "short"},
        ).status_code
        == 200
    )
    assert (
        settings_post(
            logged_in_client,
            {
                **base,
                "new_password": "brandnewpass1",
                "confirm_password": "different123",
            },
        ).status_code
        == 200
    )
    assert (
        settings_post(
            logged_in_client,
            {
                **base,
                "new_password": "brandnewpass1",
                "confirm_password": "brandnewpass1",
            },
        ).status_code
        == 302
    )
    assert login(logged_in_client, "brandnewpass1").status_code == 302


def test_password_change_without_hash_file(logged_in_client, tmp_path, monkeypatch):
    monkeypatch.setattr(cms.routes, "PASSWORD_HASH_FILE", tmp_path / "missing.txt")
    response = settings_post(
        logged_in_client,
        {
            "change_password": "1",
            "current_password": "x",
            "new_password": "brandnewpass1",
            "confirm_password": "brandnewpass1",
        },
    )
    assert response.status_code == 200


# --- settings validation branches -------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        {"session_cookie_samesite": "bogus"},
        {"preferred_url_scheme": "ftp"},
        {"permanent_session_lifetime": "10"},
    ],
)
def test_security_settings_reject_invalid_values(logged_in_client, bad):
    before = cms.config.load_settings()
    data = {
        "preferred_url_scheme": "https",
        "permanent_session_lifetime": "3600",
        "session_cookie_samesite": "Lax",
        **bad,
    }
    assert settings_post(logged_in_client, data).status_code == 302
    assert cms.config.load_settings() == before


def test_general_settings_reject_bad_json_size_and_extension(logged_in_client):
    before = cms.config.load_settings()
    base = {
        "allowed_cors_origins": "*",
        "max_content_length": "5",
        "max_json_size": "2",
        "allowed_extensions": "png",
    }
    assert (
        settings_post(logged_in_client, {**base, "max_json_size": "0"}).status_code
        == 302
    )
    assert (
        settings_post(
            logged_in_client, {**base, "allowed_extensions": "p-ng"}
        ).status_code
        == 302
    )
    assert cms.config.load_settings() == before


# --- unauthenticated pages, JSON guard, API error handler -------------------


def test_settings_renders_string_allowed_extensions(logged_in_client):
    cms.config.save_settings({"allowed_extensions": "png, jpg"})
    assert logged_in_client.get("/settings").status_code == 200


def test_settings_and_help_require_login(anon_client, logged_in_client):
    assert anon_client.get("/settings").headers["Location"] == "/login"
    assert anon_client.get("/help").headers["Location"] == "/login"
    assert logged_in_client.get("/help").status_code == 200


def test_json_payload_guard_rejects_oversized_body(client):
    response = client.post(
        "/api/v1/events",
        data="x" * (1024 * 1024 + 1),
        content_type="application/json; charset=utf-8",
    )
    assert response.status_code == 413


def test_api_error_handler_returns_json(anon_client):
    response = anon_client.get("/api/v1")
    assert response.status_code == 404
    assert response.get_json() == {"error": "Not found"}


def test_secret_key_chmod_failure_is_tolerated(app, monkeypatch):
    def boom(*args, **kwargs):
        raise OSError("no chmod")

    monkeypatch.setattr("os.chmod", boom)
    assert cms.create_app().secret_key == app.secret_key


@pytest.mark.parametrize(
    "raw, default, minimum, maximum, expected",
    [
        ("42", 1, 1, 100, 42),
        ("nope", 1, 1, 100, None),
        ("0", 1, 1, 100, None),
        ("101", 1, 1, 100, None),
        (None, 1, 1, 100, None),
    ],
)
def test_parse_bounded_int(raw, default, minimum, maximum, expected):
    assert cms.routes._parse_bounded_int(raw, default, minimum, maximum) == expected
