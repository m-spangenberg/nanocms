import logging
import os
import secrets
from datetime import timedelta
from dotenv import load_dotenv
from flask import Flask, abort, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix
from .extensions import cors, csrf, limiter

from .config import (
    DATA_DIR,
    DEFAULTS,
    UPLOAD_FOLDER,
    get_allowed_cors_origins,
    load_settings,
    write_private_file,
)
from .auth import ensure_initial_password_and_token
from .routes import main_bp


def _safe_int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _env_flag(name, default="False"):
    return os.getenv(name, default).lower() == "true"


def create_app():
    # Ensure data and upload directories exist (data holds secrets: 0700)
    try:
        DATA_DIR.mkdir(mode=0o700, exist_ok=True)
    except OSError:
        DATA_DIR.mkdir(exist_ok=True)
    UPLOAD_FOLDER.mkdir(exist_ok=True, parents=True)

    # Auto-generate or persist a secret key in data/secret_key.txt
    load_dotenv()
    SECRET_KEY_FILE = DATA_DIR / "secret_key.txt"

    if SECRET_KEY_FILE.exists():
        secret_key = SECRET_KEY_FILE.read_text().strip()
        try:
            os.chmod(SECRET_KEY_FILE, 0o600)
        except OSError:
            pass
    else:
        secret_key = secrets.token_urlsafe(32)
        write_private_file(SECRET_KEY_FILE, secret_key)

    system_settings = load_settings()
    MAX_CONTENT_LENGTH = (
        _safe_int(
            system_settings.get("max_content_length"), DEFAULTS["max_content_length"]
        )
        * 1024
        * 1024
    )
    MAX_JSON_SIZE = (
        _safe_int(system_settings.get("max_json_size"), DEFAULTS["max_json_size"])
        * 1024
        * 1024
    )

    ensure_initial_password_and_token(secret_key=secret_key)

    # Configure Flask app
    app = Flask(__name__)
    app.secret_key = secret_key
    app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
    app.config["SESSION_COOKIE_SECURE"] = bool(
        system_settings.get("session_cookie_secure", DEFAULTS["session_cookie_secure"])
    )
    # Local-HTTP escape hatch: NANOCMS_SESSION_COOKIE_SECURE=false lets the
    # login cookie work over plain HTTP on a dev machine. Never set this in
    # production (it is only honoured as an explicit env override).
    if os.getenv("NANOCMS_SESSION_COOKIE_SECURE") is not None:
        app.config["SESSION_COOKIE_SECURE"] = _env_flag("NANOCMS_SESSION_COOKIE_SECURE")
    app.config["SESSION_COOKIE_SAMESITE"] = system_settings.get(
        "session_cookie_samesite", DEFAULTS["session_cookie_samesite"]
    )
    app.config["SESSION_COOKIE_HTTPONLY"] = bool(
        system_settings.get(
            "session_cookie_httponly", DEFAULTS["session_cookie_httponly"]
        )
    )
    app.config["SESSION_PERMANENT"] = bool(
        system_settings.get("session_permanent", DEFAULTS["session_permanent"])
    )
    app.config["REMEMBER_COOKIE_SECURE"] = bool(
        system_settings.get(
            "remember_cookie_secure", DEFAULTS["remember_cookie_secure"]
        )
    )
    app.config["REMEMBER_COOKIE_HTTPONLY"] = bool(
        system_settings.get(
            "remember_cookie_httponly", DEFAULTS["remember_cookie_httponly"]
        )
    )
    app.config["PREFERRED_URL_SCHEME"] = system_settings.get(
        "preferred_url_scheme", DEFAULTS["preferred_url_scheme"]
    )
    app.config["SESSION_REFRESH_EACH_REQUEST"] = bool(
        system_settings.get(
            "session_refresh_each_request", DEFAULTS["session_refresh_each_request"]
        )
    )
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(
        seconds=_safe_int(
            system_settings.get("permanent_session_lifetime"),
            DEFAULTS["permanent_session_lifetime"],
        )
    )

    # Allow the webserver (Apache / LiteSpeed) to serve large files using X-Sendfile
    # if mod_xsendfile (or equivalent) is enabled.
    # Must be False in development/debug mode to avoid content length mismatch errors.
    is_dev = (
        os.getenv("NANOCMS_ENV", os.getenv("FLASK_ENV", "production")) == "development"
    )
    app.config["USE_X_SENDFILE"] = _env_flag("USE_X_SENDFILE") and not is_dev

    # Trust X-Forwarded-* headers only when explicitly deployed behind a proxy.
    if _env_flag("TRUST_PROXY_HEADERS"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    # Initialize extensions. CORS origins are read from settings at startup;
    # changing them in Settings requires a restart.
    cors.init_app(app, resources={r"/api/*": {"origins": get_allowed_cors_origins()}})
    csrf.init_app(app)
    limiter.init_app(app)

    # Security logging setup
    LOG_FILE = DATA_DIR / "security.log"
    try:
        LOG_FILE.parent.mkdir(exist_ok=True)
        LOG_FILE.touch(exist_ok=True)
        os.chmod(LOG_FILE, 0o600)
    except Exception:
        logging.exception(
            "Failed to create LOG_FILE in DATA_DIR; falling back to relative path"
        )
    LOG_FILE_PATH = str(LOG_FILE.resolve())

    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")

    file_handler_exists = False
    for h in list(root_logger.handlers):
        if (
            isinstance(h, logging.FileHandler)
            and getattr(h, "baseFilename", None) == LOG_FILE_PATH
        ):
            file_handler_exists = True
            break
    if not file_handler_exists:
        try:
            fh = logging.FileHandler(LOG_FILE_PATH)
            fh.setLevel(logging.INFO)
            fh.setFormatter(formatter)
            root_logger.addHandler(fh)
        except Exception:
            logging.exception(
                "Could not open absolute LOG_FILE_PATH for writing; continuing with stream handler only"
            )

    if not any(isinstance(h, logging.StreamHandler) for h in root_logger.handlers):
        sh = logging.StreamHandler()
        sh.setLevel(logging.INFO)
        sh.setFormatter(formatter)
        root_logger.addHandler(sh)

    root_logger.info(f"Logging initialized. security log: {LOG_FILE_PATH}")

    # Register blueprints
    app.register_blueprint(main_bp)

    @app.before_request
    def limit_json_payload():
        # request.mimetype strips any "; charset=..." suffix
        if request.mimetype == "application/json" and request.content_length:
            if request.content_length > MAX_JSON_SIZE:
                abort(413)

    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'"
        )
        return response

    # App-level error handlers (blueprint handlers would miss non-blueprint URLs)
    def _error(code, message):
        def handler(e):
            if request.path.startswith("/api/"):
                return jsonify({"error": message}), code
            return render_template("error.html", error=message), code

        return handler

    app.register_error_handler(400, _error(400, "Bad request"))
    app.register_error_handler(401, _error(401, "Unauthorized"))
    app.register_error_handler(403, _error(403, "Forbidden"))
    app.register_error_handler(404, _error(404, "Not found"))
    app.register_error_handler(500, _error(500, "Internal server error"))

    return app
