import json
import re
from .config import DATA_DIR, UPLOAD_FOLDER

# Stream names come from user input and become file/directory names.
# Allow word characters, dots and hyphens, but never a leading dot, a
# trailing dot, or a name that is just "." / "..".
_STREAM_NAME_RE = re.compile(r"^[\w][\w.\-]*[\w\-]$|^[\w]$")


def is_valid_stream_name(stream):
    """Return True if *stream* is a safe single-component stream name."""
    if not isinstance(stream, str) or not stream or len(stream) > 100:
        return False
    if stream in {".", ".."} or ".." in stream:
        return False
    return bool(_STREAM_NAME_RE.match(stream))


def _contained(base, candidate):
    """Resolve *candidate* and require it to live strictly inside *base*."""
    base = base.resolve()
    resolved = candidate.resolve()
    if resolved == base or base not in resolved.parents:
        raise ValueError(f"Path escapes {base}: {candidate}")
    return resolved


def get_stream_json_path(stream):
    """
    Get the file path for a given stream's JSON data.

    :param stream: The name of the stream
    :raises ValueError: If the name is invalid or escapes DATA_DIR
    """
    if not is_valid_stream_name(stream):
        raise ValueError(f"Invalid stream name: {stream!r}")
    return _contained(DATA_DIR, DATA_DIR / f"{stream}.json")


def get_stream_upload_path(stream):
    """
    Get the upload folder path for a given stream.

    :param stream: The name of the stream
    :raises ValueError: If the name is invalid or escapes UPLOAD_FOLDER
    """
    if not is_valid_stream_name(stream):
        raise ValueError(f"Invalid stream name: {stream!r}")
    return _contained(UPLOAD_FOLDER, UPLOAD_FOLDER / stream)


def get_streams():
    """
    Get a list of all available streams by scanning the DATA_DIR for JSON files.
    """
    return sorted(
        f.stem for f in DATA_DIR.glob("*.json") if is_valid_stream_name(f.stem)
    )


def read_stream_data(stream):
    """
    Read the JSON data for a given stream.

    :param stream: The name of the stream
    :return: Parsed JSON, or None if the stream does not exist
    :raises ValueError: If the name is invalid
    """
    path = get_stream_json_path(stream)
    if not path.exists():
        return None
    with open(path) as f:
        return json.load(f)


def write_stream_data(stream, data):
    """
    Write JSON data to a given stream.

    :param stream: The name of the stream
    :param data: The JSON-serializable data to write
    :raises ValueError: If the name is invalid
    """
    path = get_stream_json_path(stream)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
