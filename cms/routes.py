import json
import logging
import re
import secrets
import shutil
from flask import (
    Blueprint,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
    current_app,
    make_response,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from .auth import is_logged_in, store_token_hash, verify_token
from .config import (
    DEFAULTS,
    FIRST_START_FILE,
    PASSWORD_HASH_FILE,
    load_settings,
    save_settings,
    write_private_file,
)
from .extensions import limiter
from .storage import (
    get_stream_json_path,
    get_stream_upload_path,
    get_streams,
    is_valid_stream_name,
    read_stream_data,
    write_stream_data,
)
from .utils import DANGEROUS_EXTENSIONS, allowed_file, validate_file_content
from .validation import validate_stream_json

main_bp = Blueprint("main", __name__)

_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}
_EXTENSION_RE = re.compile(r"^[a-z0-9]{1,10}$")


def _bearer_token():
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    return None


def _is_token_required(data):
    """Check the access_token_required flag in stream data (dict or list)."""
    if isinstance(data, dict):
        return bool(data.get("access_token_required", False))
    if isinstance(data, list) and data and isinstance(data[0], dict):
        return bool(data[0].get("access_token_required", False))
    return False


@main_bp.before_request
def enforce_password_change():
    """Force a first-login password change before any other admin page."""
    if session.get("logged_in") and session.get("require_pw_change"):
        if request.endpoint is not None and request.endpoint not in (
            "main.set_password",
            "main.logout",
            "static",
        ):
            return redirect(url_for("main.set_password"))
    return None


@main_bp.route("/")
def index():
    """
    Sends the user to the dashboard if logged in, otherwise to the login page.
    """
    return (
        redirect(url_for("main.dashboard"))
        if is_logged_in()
        else redirect(url_for("main.login"))
    )


@main_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    """
    Logs the user in. If it's the first start, requires a password change.
    """
    # Check if first start: require password change
    require_pw_change = FIRST_START_FILE.exists()
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        try:
            with open(PASSWORD_HASH_FILE) as f:
                pw_hash = f.read().strip()
        except OSError:
            pw_hash = ""
        # Always run the (slow) hash check so a wrong username costs the same
        # as a wrong password.
        password_ok = bool(
            pw_hash and password and check_password_hash(pw_hash, password)
        )
        if username == "admin" and password_ok:
            # Rotate the session on privilege change (session fixation defence)
            session.clear()
            session["logged_in"] = True
            if require_pw_change:
                session["require_pw_change"] = True
                return redirect(url_for("main.set_password"))
            return redirect(url_for("main.dashboard"))
        flash("Invalid credentials", "danger")
    return render_template("login.html", require_pw_change=require_pw_change)


@main_bp.route("/set-password", methods=["GET", "POST"])
def set_password():
    """
    Sets a new password for the user.
    """
    if not session.get("logged_in") or not session.get("require_pw_change"):
        return redirect(url_for("main.login"))
    if request.method == "POST":
        new_pw = request.form.get("new_password", "")
        confirm_pw = request.form.get("confirm_password", "")
        if not new_pw or len(new_pw) < 8:
            flash("Password must be at least 8 characters.", "danger")
        elif new_pw != confirm_pw:
            flash("Passwords do not match.", "danger")
        else:
            pw_hash = generate_password_hash(new_pw)
            write_private_file(PASSWORD_HASH_FILE, pw_hash)
            if FIRST_START_FILE.exists():
                FIRST_START_FILE.unlink()
            flash("Password updated. Please log in again.", "success")
            session.clear()
            return redirect(url_for("main.login"))
    return render_template("set_password.html")


@main_bp.route("/logout", methods=["POST"])
def logout():
    """
    Logs the user out.
    """
    session.clear()
    return redirect(url_for("main.login"))


@main_bp.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    """
    Renders the dashboard and handles stream management actions.

    :return: The dashboard page
    """
    if not is_logged_in():
        return redirect(url_for("main.login"))

    # Add stream
    if request.method == "POST" and "add_stream" in request.form:
        new_stream = request.form.get("add_stream", "").strip()
        safe_name = secure_filename(new_stream)
        if not safe_name or not is_valid_stream_name(safe_name):
            flash("Invalid stream name.", "danger")
        else:
            try:
                json_path = get_stream_json_path(safe_name)
                upload_path = get_stream_upload_path(safe_name)
            except ValueError:
                flash("Invalid stream name/path.", "danger")
            else:
                if json_path.exists():
                    flash("A stream with that name already exists.", "danger")
                else:
                    json_path.write_text("[]")
                    upload_path.mkdir(exist_ok=True, parents=True)
                    flash(f"Stream '{safe_name}' created.", "success")
        return redirect(url_for("main.dashboard"))

    # Remove stream
    if request.method == "POST" and "remove_stream" in request.form:
        stream = request.form.get("remove_stream", "")
        try:
            json_path = get_stream_json_path(stream)
            upload_path = get_stream_upload_path(stream)
        except ValueError:
            flash("Invalid stream name/path.", "danger")
            return redirect(url_for("main.dashboard"))
        if json_path.exists():
            json_path.unlink()
        if upload_path.exists():
            shutil.rmtree(upload_path)
        flash(f"Stream '{stream}' deleted.", "success")
        return redirect(url_for("main.dashboard"))

    # Rename stream
    if request.method == "POST" and "rename_stream" in request.form:
        old = request.form.get("rename_stream", "")
        new = request.form.get("new_stream_name", "").strip()
        safe_new = secure_filename(new)
        if not safe_new or not is_valid_stream_name(safe_new):
            flash("Invalid new stream name.", "danger")
            return redirect(url_for("main.dashboard"))
        try:
            old_json = get_stream_json_path(old)
            new_json = get_stream_json_path(safe_new)
            old_upload = get_stream_upload_path(old)
            new_upload = get_stream_upload_path(safe_new)
        except ValueError:
            flash("Invalid stream name/path.", "danger")
            return redirect(url_for("main.dashboard"))
        if not old_json.exists():
            flash("Original stream does not exist.", "danger")
        elif new_json.exists():
            flash("A stream with that name already exists.", "danger")
        elif old_upload.exists() and new_upload.exists():
            flash("An upload folder with that name already exists.", "danger")
        else:
            old_json.rename(new_json)
            if old_upload.exists():
                old_upload.rename(new_upload)
            flash(f"Stream '{old}' renamed to '{safe_new}'.", "success")
        return redirect(url_for("main.dashboard"))

    streams = get_streams()
    # Count uploaded files for each stream
    stream_upload_counts = {}
    for stream in streams:
        try:
            upload_dir = get_stream_upload_path(stream)
        except ValueError:
            stream_upload_counts[stream] = 0
            continue
        if upload_dir.exists():
            stream_upload_counts[stream] = sum(
                1 for f in upload_dir.iterdir() if f.is_file()
            )
        else:
            stream_upload_counts[stream] = 0
    return render_template(
        "dashboard.html", streams=streams, stream_upload_counts=stream_upload_counts
    )


@main_bp.route("/edit/<stream>", methods=["GET", "POST"])
def edit_stream(stream):
    """
    Edit the JSON data for a given stream and handle file uploads.

    :param stream: The name of the stream
    """
    if not is_logged_in():
        return redirect(url_for("main.login"))

    try:
        filepath = get_stream_json_path(stream)
        stream_upload_folder = get_stream_upload_path(stream)
    except ValueError:
        return "Stream not found", 404
    if not filepath.exists():
        return "Stream not found", 404

    # Ensure per-stream upload folder exists
    stream_upload_folder.mkdir(exist_ok=True, parents=True)

    # Handle file upload
    if request.method == "POST" and "file" in request.files:
        file = request.files["file"]
        if file and file.filename:
            if not allowed_file(file.filename):
                flash("Invalid file type.", "danger")
            elif not validate_file_content(file, file.filename):
                flash("File content does not match its file type.", "danger")
            else:
                filename = secure_filename(file.filename)
                if not filename or not allowed_file(filename):
                    flash("Invalid file name.", "danger")
                else:
                    save_path = (stream_upload_folder / filename).resolve()
                    if stream_upload_folder.resolve() not in save_path.parents:
                        flash("Invalid file path.", "danger")
                    else:
                        file.save(save_path)
                        flash(f"File uploaded: {filename}", "success")

    # Handle JSON data update
    if request.method == "POST" and "data" in request.form:
        try:
            data = json.loads(request.form["data"])
        except json.JSONDecodeError:
            flash("Error saving data: invalid JSON.", "danger")
        else:
            if not validate_stream_json(data):
                flash(
                    "Error saving data: expected a list of objects or an object "
                    "with access_token_required/items.",
                    "danger",
                )
            else:
                write_stream_data(stream, data)
                flash("Saved successfully", "success")

    # List uploaded files for this stream
    uploaded_files = []
    if stream_upload_folder.exists():
        uploaded_files = [f.name for f in stream_upload_folder.iterdir() if f.is_file()]

    with open(filepath) as f:
        current_data = f.read()

    return render_template(
        "edit.html",
        stream=stream,
        data=current_data,
        uploaded_files=uploaded_files,
    )


@main_bp.route("/uploads/<stream>/<filename>", methods=["GET"])
@limiter.limit("120 per minute")
def uploaded_file(stream, filename):
    """
    Serve an uploaded file from a stream, enforcing access token if required.

    :param stream: The name of the stream
    :param filename: The name of the file to serve
    """
    try:
        upload_dir = get_stream_upload_path(stream)
    except ValueError:
        return "Invalid stream name", 400
    if not allowed_file(filename):
        return "Invalid filename", 400

    file_path = (upload_dir / filename).resolve()
    if upload_dir.resolve() not in file_path.parents:
        return "Invalid file path", 400
    if not file_path.is_file():
        return "File not found", 404

    # Check if access_token_required is set for this stream
    try:
        stream_data = read_stream_data(stream)
    except (OSError, ValueError, json.JSONDecodeError):
        stream_data = None
    access_token_required = _is_token_required(stream_data)

    # Enforce HTTPS for token-protected endpoints
    if access_token_required and not request.is_secure and not is_logged_in():
        return "HTTPS required for token-protected uploads", 403

    if access_token_required and not is_logged_in():
        token = _bearer_token()
        if not token:
            return "Missing or invalid Authorization header", 401
        if not verify_token(token, current_app.secret_key):
            return "Unauthorized", 403
        logging.info(
            f"File access: {filename} in {stream} by token from {request.remote_addr}"
        )
    elif is_logged_in():
        logging.info(
            f"File access: {filename} in {stream} by admin from {request.remote_addr}"
        )

    # If configured, prefer offloading file transfer to the webserver via X-Sendfile
    if current_app.config.get("USE_X_SENDFILE"):
        # Add both common X-Sendfile and LiteSpeed header variants to support different hosts
        resp = make_response("")
        resp.headers["X-Sendfile"] = str(file_path)
        # LiteSpeed/CloudLinux sometimes recognizes X-LiteSpeed-Location
        resp.headers["X-LiteSpeed-Location"] = str(file_path)
        # Provide a minimal content-disposition so browsers treat it as a download
        resp.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
        # Let the webserver set the proper Content-Type
        return resp

    # Images are embedded by frontends; everything else downloads as an
    # attachment so an uploaded file can never render as a document.
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    return send_from_directory(
        str(upload_dir), filename, as_attachment=ext not in _IMAGE_EXTENSIONS
    )


@main_bp.route("/uploads/<stream>/<filename>/delete", methods=["POST"])
def delete_uploaded_file(stream, filename):
    """
    Delete an uploaded file from a stream.

    :param stream: The name of the stream
    :param filename: The name of the file to delete
    """
    if not is_logged_in():
        return redirect(url_for("main.login"))
    try:
        upload_dir = get_stream_upload_path(stream)
    except ValueError:
        flash("Invalid stream name.", "danger")
        return redirect(url_for("main.dashboard"))
    if not allowed_file(filename):
        flash("Invalid filename.", "danger")
        return redirect(url_for("main.edit_stream", stream=stream))
    file_path = (upload_dir / filename).resolve()
    if upload_dir.resolve() not in file_path.parents:
        flash("Invalid file path.", "danger")
        return redirect(url_for("main.edit_stream", stream=stream))
    if file_path.exists():
        file_path.unlink()
        logging.info(
            f"Deleted file: {filename} in {stream} by admin from {request.remote_addr}"
        )
        flash(f"Deleted file: {filename}", "success")
    else:
        flash("File not found.", "danger")
    return redirect(url_for("main.edit_stream", stream=stream))


@main_bp.route("/api/v1/<stream>")
@limiter.limit("120 per minute")
def api_stream(stream):
    """
    API endpoint to retrieve stream data, enforcing access token if required.

    :param stream: The name of the stream
    """
    try:
        filepath = get_stream_json_path(stream)
    except ValueError:
        return jsonify({"error": "Invalid stream path"}), 400
    if not filepath.exists():
        return jsonify({"error": "Stream not found"}), 404
    try:
        with open(filepath) as f:
            data = json.load(f)
    except json.JSONDecodeError:
        return jsonify({"error": "Stream data is not valid JSON"}), 500

    if _is_token_required(data):
        # Enforce HTTPS for token-protected endpoints
        if not request.is_secure and not is_logged_in():
            return jsonify({"error": "HTTPS required for token-protected streams"}), 403
        token = _bearer_token()
        if not token:
            return jsonify({"error": "Missing or invalid Authorization header"}), 401
        if not verify_token(token, current_app.secret_key):
            return jsonify({"error": "Unauthorized"}), 403

    return jsonify(data)


def handle_api_token_form(request, session):
    """
    Handle API token regeneration form.

    :param request: The Flask request object
    :param session: The Flask session object
    """
    if "regenerate_token" in request.form:
        token = secrets.token_urlsafe(24)
        store_token_hash(token, current_app.secret_key)
        session["show_api_token_once"] = token
        flash(
            "New API access token generated. Please copy it now; it will not be shown again.",
            "success",
        )
        return redirect(url_for("main.settings"))
    return None


def handle_password_form(request):
    """
    Handle password change form.

    :param request: The Flask request object
    """
    if "change_password" in request.form:
        current_pw = request.form.get("current_password", "")
        new_pw = request.form.get("new_password", "")
        confirm_pw = request.form.get("confirm_password", "")
        try:
            with open(PASSWORD_HASH_FILE) as f:
                pw_hash = f.read().strip()
        except OSError:
            pw_hash = ""
        if not pw_hash or not check_password_hash(pw_hash, current_pw):
            flash("Current password is incorrect.", "danger")
        elif not new_pw or len(new_pw) < 8:
            flash("New password must be at least 8 characters.", "danger")
        elif new_pw != confirm_pw:
            flash("New passwords do not match.", "danger")
        else:
            new_hash = generate_password_hash(new_pw)
            write_private_file(PASSWORD_HASH_FILE, new_hash)
            flash("Password changed successfully.", "success")
            return redirect(url_for("main.settings"))
    return None


def _parse_bounded_int(raw, default, minimum, maximum):
    """Parse an int form value within bounds; return None if invalid."""
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    if not minimum <= value <= maximum:
        return None
    return value


def handle_general_settings_form(request, settings):
    """
    Handle general settings form.

    :param request: The Flask request object
    :param settings: The current settings dictionary
    """
    if not any(
        key in request.form
        for key in (
            "allowed_cors_origins",
            "max_content_length",
            "max_json_size",
            "allowed_extensions",
        )
    ):
        return None

    def reject(message):
        flash(message, "danger")
        return redirect(url_for("main.settings"))

    raw_origins = request.form.get("allowed_cors_origins", "*")
    origins = [
        o.strip()
        for o in raw_origins.replace("\r", "").replace("\n", ",").split(",")
        if o.strip()
    ]
    for origin in origins:
        if origin != "*" and not origin.startswith(("http://", "https://")):
            return reject(f"Invalid CORS origin: {origin!r}")

    max_content_length = _parse_bounded_int(
        request.form.get("max_content_length", DEFAULTS["max_content_length"]),
        DEFAULTS["max_content_length"],
        1,
        1024,
    )
    if max_content_length is None:
        return reject("Max upload size must be a number between 1 and 1024 MB.")
    max_json_size = _parse_bounded_int(
        request.form.get("max_json_size", DEFAULTS["max_json_size"]),
        DEFAULTS["max_json_size"],
        1,
        256,
    )
    if max_json_size is None:
        return reject("Max JSON payload size must be a number between 1 and 256 MB.")

    extensions = [
        e.strip().lower()
        for e in request.form.get("allowed_extensions", "").split(",")
        if e.strip()
    ]
    if not extensions:
        return reject("At least one allowed file extension is required.")
    for ext in extensions:
        if not _EXTENSION_RE.match(ext):
            return reject(f"Invalid file extension: {ext!r}")
        if ext in DANGEROUS_EXTENSIONS:
            return reject(f"File extension is not allowed: {ext!r}")

    settings["allowed_cors_origins"] = origins
    settings["max_content_length"] = max_content_length
    settings["max_json_size"] = max_json_size
    settings["allowed_extensions"] = extensions
    save_settings(settings)
    flash("General settings updated! (Size limits apply on restart)", "success")
    return redirect(url_for("main.settings"))


_SECURITY_FORM_KEYS = (
    "session_cookie_secure",
    "session_cookie_httponly",
    "session_permanent",
    "remember_cookie_secure",
    "remember_cookie_httponly",
    "preferred_url_scheme",
    "session_refresh_each_request",
    "permanent_session_lifetime",
    "session_cookie_samesite",
)


def handle_security_settings_form(request, settings):
    """
    Handle security settings form.

    :param request: The Flask request object
    :param settings: The current settings dictionary
    """
    if not any(key in request.form for key in _SECURITY_FORM_KEYS):
        return None

    def reject(message):
        flash(message, "danger")
        return redirect(url_for("main.settings"))

    samesite = request.form.get(
        "session_cookie_samesite", DEFAULTS["session_cookie_samesite"]
    )
    if samesite not in ("Strict", "Lax", "None"):
        return reject("Invalid SameSite value.")
    scheme = request.form.get("preferred_url_scheme", DEFAULTS["preferred_url_scheme"])
    if scheme not in ("http", "https"):
        return reject("Invalid URL scheme.")
    lifetime = _parse_bounded_int(
        request.form.get(
            "permanent_session_lifetime", DEFAULTS["permanent_session_lifetime"]
        ),
        DEFAULTS["permanent_session_lifetime"],
        60,
        86400,
    )
    if lifetime is None:
        return reject(
            "Permanent session lifetime must be between 60 and 86400 seconds."
        )

    session_cookie_secure = request.form.get("session_cookie_secure") == "on"
    if samesite == "None" and not session_cookie_secure:
        return reject("SameSite=None requires the Secure cookie flag.")

    settings["session_cookie_secure"] = session_cookie_secure
    settings["session_cookie_httponly"] = (
        request.form.get("session_cookie_httponly") == "on"
    )
    settings["session_permanent"] = request.form.get("session_permanent") == "on"
    settings["remember_cookie_secure"] = (
        request.form.get("remember_cookie_secure") == "on"
    )
    settings["remember_cookie_httponly"] = (
        request.form.get("remember_cookie_httponly") == "on"
    )
    settings["preferred_url_scheme"] = scheme
    settings["session_refresh_each_request"] = (
        request.form.get("session_refresh_each_request") == "on"
    )
    settings["permanent_session_lifetime"] = lifetime
    settings["session_cookie_samesite"] = samesite
    save_settings(settings)
    flash("Security settings updated! (Applies on restart)", "success")
    return redirect(url_for("main.settings"))


@main_bp.route("/settings", methods=["GET", "POST"])
def settings():
    """
    Handles GET and POST requests for the settings page.
    """
    if not is_logged_in():
        return redirect(url_for("main.login"))
    settings = load_settings()

    # Handle POST forms
    if request.method == "POST":
        for handler in [
            lambda: handle_api_token_form(request, session),
            lambda: handle_password_form(request),
            lambda: handle_general_settings_form(request, settings),
            lambda: handle_security_settings_form(request, settings),
        ]:
            result = handler()
            if result is not None:
                return result

    # Prepare allowed_cors_origins for textarea display
    allowed_cors_origins = settings.get(
        "allowed_cors_origins", DEFAULTS["allowed_cors_origins"]
    )
    if isinstance(allowed_cors_origins, list):
        allowed_cors_origins = "\n".join(allowed_cors_origins)
    _exts = settings.get("allowed_extensions", DEFAULTS["allowed_extensions"])
    if isinstance(_exts, str):
        _exts = [e.strip() for e in _exts.split(",") if e.strip()]
    allowed_extensions = ", ".join(_exts)
    api_access_token = None
    if session.get("show_api_token_once"):
        api_access_token = session.pop("show_api_token_once")

    return render_template(
        "settings.html",
        allowed_cors_origins=allowed_cors_origins,
        max_content_length=settings.get(
            "max_content_length", DEFAULTS["max_content_length"]
        ),
        max_json_size=settings.get("max_json_size", DEFAULTS["max_json_size"]),
        allowed_extensions=allowed_extensions,
        session_cookie_secure=settings.get(
            "session_cookie_secure", DEFAULTS["session_cookie_secure"]
        ),
        session_cookie_httponly=settings.get(
            "session_cookie_httponly", DEFAULTS["session_cookie_httponly"]
        ),
        session_permanent=settings.get(
            "session_permanent", DEFAULTS["session_permanent"]
        ),
        remember_cookie_secure=settings.get(
            "remember_cookie_secure", DEFAULTS["remember_cookie_secure"]
        ),
        remember_cookie_httponly=settings.get(
            "remember_cookie_httponly", DEFAULTS["remember_cookie_httponly"]
        ),
        preferred_url_scheme=settings.get(
            "preferred_url_scheme", DEFAULTS["preferred_url_scheme"]
        ),
        session_refresh_each_request=settings.get(
            "session_refresh_each_request", DEFAULTS["session_refresh_each_request"]
        ),
        permanent_session_lifetime=settings.get(
            "permanent_session_lifetime", DEFAULTS["permanent_session_lifetime"]
        ),
        session_cookie_samesite=settings.get(
            "session_cookie_samesite", DEFAULTS["session_cookie_samesite"]
        ),
        api_access_token=api_access_token,
    )


@main_bp.route("/help")
def help_view():
    """
    Renders the help page.
    """
    if not is_logged_in():
        return redirect(url_for("main.login"))
    return render_template("help.html")
