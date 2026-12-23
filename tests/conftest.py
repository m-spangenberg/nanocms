import re

import pytest

import cms
import cms.auth
import cms.config
import cms.routes
import cms.storage


@pytest.fixture()
def app(tmp_path, monkeypatch):
    """Create the app against a throwaway data/upload tree in tmp_path."""
    data_dir = tmp_path / "data"
    upload_dir = tmp_path / "uploads"
    paths = {
        "DATA_DIR": data_dir,
        "UPLOAD_FOLDER": upload_dir,
        "SETTINGS_FILE": data_dir / "settings.yaml",
        "PASSWORD_HASH_FILE": data_dir / "admin_pw_hash.txt",
        "ACCESS_TOKEN_FILE": data_dir / "access_token.txt",
        "FIRST_START_FILE": data_dir / "first_start_pw.txt",
    }
    for module in (cms.config, cms.auth, cms.routes, cms.storage, cms):
        for name, value in paths.items():
            if hasattr(module, name):
                monkeypatch.setattr(module, name, value)

    application = cms.create_app()
    application.config["TESTING"] = False
    application.config["RATELIMIT_ENABLED"] = False
    return application


def make_client(app, scheme="https"):
    test_client = app.test_client()
    # Requests default to PREFERRED_URL_SCHEME (https) via Flask's
    # EnvironBuilder; pass url_scheme="http" per request for HTTP tests.
    test_client.environ_base.update(
        {"wsgi.url_scheme": scheme, "HTTP_HOST": "localhost"}
    )
    return test_client


@pytest.fixture()
def client(app):
    return make_client(app)


@pytest.fixture()
def anon_client(app):
    """A separate, never-logged-in client (unlike ``client``, which
    ``logged_in_client`` logs in by sharing it)."""
    return make_client(app)


def csrf_token(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, f"no CSRF token found on {path}"
    return match.group(1)


def post_form(client, path, data):
    return client.post(path, data=data, headers={"Referer": f"https://localhost{path}"})


NEW_PASSWORD = "newpassword123"


def login(client, password):
    return post_form(
        client,
        "/login",
        {
            "username": "admin",
            "password": password,
            "csrf_token": csrf_token(client, "/login"),
        },
    )


def complete_first_login(client, first_password):
    """Log in with the generated password, set a new one, log in again."""
    response = login(client, first_password)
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
    response = login(client, NEW_PASSWORD)
    assert response.status_code == 302
    assert response.headers["Location"] == "/dashboard"
    return client


@pytest.fixture()
def logged_in_client(client, app):
    first_password = (cms.config.FIRST_START_FILE).read_text().strip()
    return complete_first_login(client, first_password)
