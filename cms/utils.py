import re
from .config import get_allowed_extensions

_FILENAME_RE = re.compile(r"^[\w\-.]+$")

# Magic-byte signatures for the built-in upload types. Uploads whose
# extension is not listed here (custom admin-configured types) cannot be
# verified by content and are accepted on extension alone.
_MAGIC_BYTES = {
    "png": (b"\x89PNG\r\n\x1a\n",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "pdf": (b"%PDF-",),
}

# Extensions that are scriptable or executable. Blocking them at upload
# time prevents stored-XSS / script hosting via the upload folder.
DANGEROUS_EXTENSIONS = {
    "html",
    "htm",
    "xhtml",
    "js",
    "mjs",
    "cjs",
    "svg",
    "xml",
    "php",
    "phtml",
    "phar",
    "asp",
    "aspx",
    "jsp",
    "exe",
    "dll",
    "com",
    "scr",
    "sh",
    "bash",
    "bat",
    "cmd",
    "ps1",
    "swf",
}


def allowed_file(filename):
    """
    Check if the uploaded file has an allowed extension and a safe filename.

    :param filename: The name of the file to check
    :return: True if the file is allowed, False otherwise
    """
    if not filename or filename.startswith(".") or "/" in filename or "\\" in filename:
        return False
    if not _FILENAME_RE.match(filename):
        return False
    if "." not in filename:
        return False
    return filename.rsplit(".", 1)[1].lower() in get_allowed_extensions()


def validate_file_content(file_storage, filename):
    """
    Verify the leading bytes of an upload match its claimed extension.

    Only enforced for png/jpg/jpeg/pdf. The file position is restored
    so the caller can still save it afterwards.

    :param file_storage: A Werkzeug FileStorage
    :param filename: The original filename
    :return: True if the content matches (or cannot be checked), False otherwise
    """
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    signatures = _MAGIC_BYTES.get(ext)
    if not signatures:
        return True
    try:
        file_storage.seek(0)
        header = file_storage.read(16)
    finally:
        file_storage.seek(0)
    return any(header.startswith(sig) for sig in signatures)
