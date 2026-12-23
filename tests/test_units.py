import io

import pytest

import cms
import cms.auth
import cms.config
import cms.storage
from cms import _env_flag, _safe_int
from cms.storage import _contained, read_stream_data
from cms.utils import allowed_file, validate_file_content
from cms.validation import validate_stream_json


def test_safe_int_and_env_flag(monkeypatch):
    assert _safe_int("42", 1) == 42
    assert _safe_int("nope", 7) == 7
    assert _safe_int(None, 9) == 9
    monkeypatch.setenv("NANOCMS_TEST_FLAG", "TrUe")
    assert _env_flag("NANOCMS_TEST_FLAG") is True
    assert _env_flag("NANOCMS_TEST_FLAG_MISSING") is False


def test_second_create_app_reuses_secret_key(app):
    assert cms.create_app().secret_key == app.secret_key


def test_session_cookie_secure_env_override(app, monkeypatch):
    monkeypatch.setenv("NANOCMS_SESSION_COOKIE_SECURE", "false")
    assert cms.create_app().config["SESSION_COOKIE_SECURE"] is False


def test_trust_proxy_headers_enables_proxyfix(app, monkeypatch):
    from werkzeug.middleware.proxy_fix import ProxyFix

    monkeypatch.setenv("TRUST_PROXY_HEADERS", "true")
    assert isinstance(cms.create_app().wsgi_app, ProxyFix)


def test_write_private_file_survives_chmod_failure(tmp_path, monkeypatch):
    def boom(*args, **kwargs):
        raise OSError("no chmod")

    monkeypatch.setattr(cms.config.os, "chmod", boom)
    path = tmp_path / "secret.txt"
    cms.config.write_private_file(path, "value")
    assert path.read_text() == "value"


def test_load_settings_falls_back_on_malformed_yaml(app):
    cms.config.SETTINGS_FILE.write_text("{unclosed")
    settings = cms.config.load_settings()
    assert settings["max_content_length"] == cms.config.DEFAULTS["max_content_length"]
    assert settings["allowed_extensions"] == cms.config.DEFAULTS["allowed_extensions"]


def test_get_allowed_cors_origins_string_and_invalid(app):
    cms.config.save_settings({"allowed_cors_origins": "https://a.com, https://b.com"})
    assert cms.config.get_allowed_cors_origins() == ["https://a.com", "https://b.com"]
    cms.config.save_settings({"allowed_cors_origins": 42})
    assert cms.config.get_allowed_cors_origins() == ["*"]


def test_get_allowed_extensions_string_and_invalid(app):
    cms.config.save_settings({"allowed_extensions": "PNG, JPG"})
    assert cms.config.get_allowed_extensions() == {"png", "jpg"}
    cms.config.save_settings({"allowed_extensions": 42})
    assert cms.config.get_allowed_extensions() == {"png", "jpg", "jpeg", "pdf"}


def test_verify_token_missing_file_returns_false(app, tmp_path, monkeypatch):
    monkeypatch.setattr(cms.auth, "ACCESS_TOKEN_FILE", tmp_path / "missing.txt")
    assert cms.auth.verify_token("anything", "secret") is False


def test_contained_rejects_base_itself(app):
    with pytest.raises(ValueError):
        _contained(cms.storage.DATA_DIR, cms.storage.DATA_DIR)


def test_read_stream_data_missing_returns_none(app):
    assert read_stream_data("nope") is None


@pytest.mark.parametrize(
    "filename",
    [".hidden.png", "a/b.png", "a\\b.png", "noextension", "sp ace.png", ""],
)
def test_allowed_file_rejects_unsafe_names(app, filename):
    assert allowed_file(filename) is False


def test_validate_file_content_unknown_extension_is_accepted(app):
    assert validate_file_content(io.BytesIO(b"anything"), "notes.txt") is True


@pytest.mark.parametrize(
    "data, expected",
    [
        ([], True),
        ([{"a": 1}], True),
        ([1], False),
        ({"access_token_required": True, "items": [{"a": 1}]}, True),
        ({"access_token_required": "yes"}, False),
        ({"items": [1]}, False),
        (42, False),
        ("text", False),
    ],
)
def test_validate_stream_json_shapes(data, expected):
    assert validate_stream_json(data) is expected
