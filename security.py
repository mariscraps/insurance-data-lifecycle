"""Encryption helpers for owner-uploaded files."""

import os
from pathlib import Path
import secrets
import uuid

from cryptography.fernet import Fernet
from cryptography.fernet import InvalidToken


ENCRYPTED_FILE_PREFIX = b"DATACYCLE-FERNET-V1:"


def _load_or_create_secret(path, generate):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(
            str(path),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except FileExistsError:
        return path.read_bytes()
    value = generate()
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(value)
    return value


def initialize_file_encryption(app):
    key = app.config.get("DATA_ENCRYPTION_KEY")
    if key is None:
        key = _load_or_create_secret(
            app.config["DATA_ENCRYPTION_KEY_PATH"],
            Fernet.generate_key,
        )
    if isinstance(key, str):
        key = key.encode("ascii")
    Fernet(key)
    app.config["DATA_ENCRYPTION_KEY"] = key
    if not app.config.get("SECRET_KEY"):
        session_key = _load_or_create_secret(
            app.config["APP_SECRET_KEY_PATH"],
            lambda: secrets.token_urlsafe(32).encode("ascii"),
        )
        app.config["SECRET_KEY"] = session_key.decode("ascii")


def is_encrypted_file(path, app):
    with Path(path).open("rb") as stream:
        content = stream.read()
    if not content.startswith(ENCRYPTED_FILE_PREFIX):
        return False
    try:
        Fernet(app.config["DATA_ENCRYPTION_KEY"]).decrypt(
            content[len(ENCRYPTED_FILE_PREFIX):]
        )
    except InvalidToken:
        return False
    return True


def encrypt_file(path, app):
    path = Path(path)
    if is_encrypted_file(path, app):
        return
    with path.open("rb") as stream:
        content = stream.read()

    stat = path.stat()
    encrypted = ENCRYPTED_FILE_PREFIX + Fernet(
        app.config["DATA_ENCRYPTION_KEY"]
    ).encrypt(content)
    temporary_path = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary_path.write_bytes(encrypted)
        os.replace(temporary_path, path)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()
    os.utime(path, (stat.st_atime, stat.st_mtime))


def read_file(path, app):
    with Path(path).open("rb") as stream:
        content = stream.read()
    if not content.startswith(ENCRYPTED_FILE_PREFIX):
        raise ValueError("An owner upload marked as encrypted is stored as plaintext.")
    return Fernet(app.config["DATA_ENCRYPTION_KEY"]).decrypt(
        content[len(ENCRYPTED_FILE_PREFIX):]
    )
