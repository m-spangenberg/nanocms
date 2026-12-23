import pytest

import cms.config
from tests.conftest import csrf_token, post_form


def settings_post(client, data):
    return post_form(
        client,
        "/settings",
        {**data, "csrf_token": csrf_token(client, "/settings")},
    )


def test_general_settings_save_and_apply(logged_in_client):
    response = settings_post(
        logged_in_client,
        {
            "allowed_cors_origins": "https://example.com",
            "max_content_length": "5",
            "max_json_size": "2",
            "allowed_extensions": "png, txt",
        },
    )
    assert response.status_code == 302
    settings = cms.config.load_settings()
    assert settings["allowed_cors_origins"] == ["https://example.com"]
    assert settings["max_content_length"] == 5
    assert settings["max_json_size"] == 2
    assert settings["allowed_extensions"] == ["png", "txt"]


@pytest.mark.parametrize(
    "bad",
    [
        {
            "allowed_cors_origins": "not-a-url",
            "max_content_length": "5",
            "max_json_size": "2",
            "allowed_extensions": "png",
        },
        {
            "allowed_cors_origins": "*",
            "max_content_length": "0",
            "max_json_size": "2",
            "allowed_extensions": "png",
        },
        {
            "allowed_cors_origins": "*",
            "max_content_length": "5",
            "max_json_size": "2",
            "allowed_extensions": "html",
        },
        {
            "allowed_cors_origins": "*",
            "max_content_length": "5",
            "max_json_size": "2",
            "allowed_extensions": "",
        },
    ],
)
def test_general_settings_reject_invalid_values(logged_in_client, bad):
    before = cms.config.load_settings()
    response = settings_post(logged_in_client, bad)
    assert response.status_code == 302
    assert cms.config.load_settings() == before


def test_security_settings_save_all_fields(logged_in_client):
    response = settings_post(
        logged_in_client,
        {
            "session_cookie_secure": "on",
            "session_cookie_httponly": "on",
            "session_permanent": "on",
            "remember_cookie_secure": "on",
            "remember_cookie_httponly": "on",
            "preferred_url_scheme": "https",
            "session_refresh_each_request": "on",
            "permanent_session_lifetime": "7200",
            "session_cookie_samesite": "Lax",
        },
    )
    assert response.status_code == 302
    settings = cms.config.load_settings()
    assert settings["session_cookie_secure"] is True
    assert settings["session_permanent"] is True
    assert settings["permanent_session_lifetime"] == 7200
    assert settings["session_cookie_samesite"] == "Lax"


def test_security_settings_reject_samesite_none_without_secure(logged_in_client):
    before = cms.config.load_settings()
    response = settings_post(
        logged_in_client,
        {
            "preferred_url_scheme": "https",
            "permanent_session_lifetime": "3600",
            "session_cookie_samesite": "None",
        },
    )
    assert response.status_code == 302
    assert cms.config.load_settings() == before


def test_password_change_requires_current_password(logged_in_client):
    response = settings_post(
        logged_in_client,
        {
            "change_password": "1",
            "current_password": "wrong",
            "new_password": "brandnewpass1",
            "confirm_password": "brandnewpass1",
        },
    )
    # A rejected change re-renders the settings page (200) with a flash.
    assert response.status_code == 200
    # Old password still works after a rejected change.
    from tests.conftest import login

    assert login(logged_in_client, "newpassword123").status_code == 302
