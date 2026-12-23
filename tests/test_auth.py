import stat

import pytest

from tests.conftest import NEW_PASSWORD, csrf_token, login, post_form


def test_unauthenticated_dashboard_redirects_to_login(client):
    response = client.get("/dashboard")
    assert response.status_code == 302
    assert response.headers["Location"] == "/login"


def test_wrong_password_stays_on_login(client):
    response = login(client, "not-the-password")
    assert response.status_code == 200
    assert b"Invalid credentials" in response.data


def test_first_login_forces_password_change(client):
    import cms.config

    first_password = cms.config.FIRST_START_FILE.read_text().strip()
    response = login(client, first_password)
    assert response.status_code == 302
    assert response.headers["Location"] == "/set-password"

    # The before-request gate blocks admin pages until the password changes.
    response = client.get("/dashboard")
    assert response.status_code == 302
    assert response.headers["Location"] == "/set-password"

    response = post_form(
        client,
        "/set-password",
        {
            "new_password": NEW_PASSWORD,
            "confirm_password": NEW_PASSWORD,
            "csrf_token": csrf_token(client, "/set-password"),
        },
    )
    assert response.status_code == 302
    assert response.headers["Location"] == "/login"
    assert not cms.config.FIRST_START_FILE.exists()

    response = login(client, NEW_PASSWORD)
    assert response.status_code == 302
    assert response.headers["Location"] == "/dashboard"
    assert client.get("/dashboard").status_code == 200


def test_logout_is_post_only(logged_in_client):
    assert logged_in_client.get("/logout").status_code == 405
    response = post_form(
        logged_in_client,
        "/logout",
        {"csrf_token": csrf_token(logged_in_client, "/dashboard")},
    )
    assert response.status_code == 302
    assert response.headers["Location"] == "/login"
    response = logged_in_client.get("/dashboard")
    assert response.status_code == 302
    assert response.headers["Location"] == "/login"


def test_secret_files_are_private(app):
    import cms.config

    for path in (
        cms.config.PASSWORD_HASH_FILE,
        cms.config.ACCESS_TOKEN_FILE,
        cms.config.FIRST_START_FILE,
    ):
        assert path.exists(), path
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, path
