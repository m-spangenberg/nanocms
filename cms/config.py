import os
import yaml
from pathlib import Path

DEFAULTS = {
    "max_content_length": 10,  # MB
    "max_json_size": 1,  # MB
    "allowed_extensions": ["png", "jpg", "jpeg", "pdf"],
    "session_cookie_secure": True,
    "session_cookie_samesite": "Strict",
    "session_cookie_httponly": True,
    "session_permanent": False,
    "remember_cookie_secure": True,
    "remember_cookie_httponly": True,
    "preferred_url_scheme": "https",
    "session_refresh_each_request": True,
    "permanent_session_lifetime": 3600,  # seconds (1 hour)
    "allowed_cors_origins": ["*"],
}

APP_ROOT = Path(__file__).parent.parent.resolve()
DATA_DIR = (APP_ROOT / "data").resolve()
UPLOAD_FOLDER = (APP_ROOT / "cms/static/uploads").resolve()
SETTINGS_FILE = DATA_DIR / "settings.yaml"
PASSWORD_HASH_FILE = DATA_DIR / "admin_pw_hash.txt"
ACCESS_TOKEN_FILE = DATA_DIR / "access_token.txt"
FIRST_START_FILE = DATA_DIR / "first_start_pw.txt"


def write_private_file(path, content):
    """Write text to *path* with 0600 permissions (owner read/write only)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, content.encode())
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


_settings_cache = {"key": None, "value": None}


def load_settings():
    """
    Load settings from the SETTINGS_FILE, applying defaults where necessary.

    A missing or malformed settings file falls back to defaults instead of
    crashing the app at startup. The result is cached by file mtime/size so
    hot paths (CORS, uploads) do not re-read YAML on every request; a copy
    is returned so callers cannot mutate the cache.
    """
    try:
        stat = SETTINGS_FILE.stat()
        key = (str(SETTINGS_FILE), stat.st_mtime_ns, stat.st_size)
    except OSError:
        key = (str(SETTINGS_FILE), None, None)
    if _settings_cache["key"] == key and _settings_cache["value"] is not None:
        return dict(_settings_cache["value"])
    settings = {}
    if SETTINGS_FILE.exists():
        try:
            with open(SETTINGS_FILE, "r") as f:
                loaded = yaml.safe_load(f)
            if isinstance(loaded, dict):
                settings = loaded
        except (OSError, yaml.YAMLError):
            settings = {}
    for k, v in DEFAULTS.items():
        if k not in settings:
            settings[k] = v
    _settings_cache["key"] = key
    _settings_cache["value"] = dict(settings)
    return settings


def save_settings(settings):
    """
    Save settings to the SETTINGS_FILE.

    :param settings: The settings dictionary to save
    """
    write_private_file(SETTINGS_FILE, yaml.safe_dump(settings))


def get_allowed_cors_origins():
    """
    Get the list of allowed CORS origins from settings.

    :return: A list of allowed CORS origins
    """
    settings = load_settings()
    origins = settings.get("allowed_cors_origins", DEFAULTS["allowed_cors_origins"])
    if isinstance(origins, str):
        origins = [o.strip() for o in origins.split(",") if o.strip()]
    elif isinstance(origins, list):
        origins = [str(o).strip() for o in origins if str(o).strip()]
    else:
        origins = list(DEFAULTS["allowed_cors_origins"])
    return origins


def get_allowed_extensions():
    """
    Get the set of allowed file extensions from settings.

    :return: A set of allowed file extensions
    """
    settings = load_settings()
    exts = settings.get("allowed_extensions", DEFAULTS["allowed_extensions"])
    if isinstance(exts, str):
        exts = [e.strip().lower() for e in exts.split(",") if e.strip()]
    elif isinstance(exts, list):
        exts = [str(e).strip().lower() for e in exts if str(e).strip()]
    else:
        exts = list(DEFAULTS["allowed_extensions"])
    return set(exts)
