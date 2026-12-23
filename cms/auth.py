import hmac
import hashlib
import secrets
from flask import session
from werkzeug.security import generate_password_hash
from .config import (
    PASSWORD_HASH_FILE,
    ACCESS_TOKEN_FILE,
    FIRST_START_FILE,
    write_private_file,
)


def is_logged_in():
    """
    Check if the user is logged in based on the session.

    :return: True if logged in, False otherwise
    """
    return bool(session.get("logged_in"))


def hash_token(token, secret_key):
    """
    Hash the token using HMAC with SHA-256.

    :param token: The access token to be hashed
    :param secret_key: The secret key used for hashing

    :return: The hashed token as a hexadecimal string
    """
    key = secret_key.encode() if isinstance(secret_key, str) else secret_key
    return hmac.new(key, token.encode(), hashlib.sha256).hexdigest()


def store_token_hash(token, secret_key):
    """
    Store the hashed token in the ACCESS_TOKEN_FILE.

    :param token: The access token to be hashed and stored
    :param secret_key: The secret key used for hashing

    :return: The hashed token
    """
    token_hash = hash_token(token, secret_key)
    write_private_file(ACCESS_TOKEN_FILE, token_hash)
    return token_hash


def verify_token(token, secret_key):
    """
    Verify the provided token against the stored hash.

    :param token: The access token to verify
    :param secret_key: The secret key used for hashing

    :return: True if the token is valid, False otherwise
    """
    if not token or not ACCESS_TOKEN_FILE.exists():
        return False
    token_hash = hash_token(token, secret_key)
    with open(ACCESS_TOKEN_FILE) as f:
        stored_hash = f.read().strip()
    return hmac.compare_digest(token_hash, stored_hash)


def ensure_initial_password_and_token(secret_key):
    """
    Ensure that an initial admin password and API access token exist.
    If not, generate them and store appropriately.

    :param secret_key: The secret key used for hashing

    :return: None
    """
    if not PASSWORD_HASH_FILE.exists():
        password = secrets.token_urlsafe(9)  # 12 characters, 72 bits of entropy
        pw_hash = generate_password_hash(password)
        write_private_file(PASSWORD_HASH_FILE, pw_hash)
        write_private_file(FIRST_START_FILE, password)
        print("\n*** nanoCMS FIRST START ***")
        print(f"Temporary admin password: {password}")
        print("You will be required to set a new password on first login.\n")
    if not ACCESS_TOKEN_FILE.exists():
        token = secrets.token_urlsafe(24)
        store_token_hash(token, secret_key)
        print(f"API access token generated: {token}\n")
