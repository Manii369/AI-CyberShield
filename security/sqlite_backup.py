import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from migrations import LATEST_SCHEMA_VERSION


def _validate_database(path):
    with closing(sqlite3.connect(path)) as db:
        _validate_connection(db)


def _copy_database(source, destination):
    source_path = Path(source).expanduser().resolve()
    destination_path = Path(destination).expanduser().absolute()
    if source_path == destination_path.resolve():
        raise ValueError("Source and destination must be different files.")
    if not source_path.is_file():
        raise FileNotFoundError("The source database file does not exist.")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    if destination_path.exists() or destination_path.is_symlink():
        raise FileExistsError("Refusing to overwrite an existing destination.")

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination_path.name}.",
        suffix=".tmp",
        dir=destination_path.parent,
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    try:
        with closing(sqlite3.connect(source_path)) as source_db:
            with closing(sqlite3.connect(temporary_path)) as destination_db:
                source_db.backup(destination_db)
                _validate_connection(destination_db)
        os.chmod(temporary_path, 0o600)
        os.link(temporary_path, destination_path)
        temporary_path.unlink()
        directory_fd = os.open(destination_path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()
    return destination_path


def _validate_connection(db):
    integrity = db.execute("PRAGMA integrity_check").fetchone()
    if integrity is None or integrity[0] != "ok":
        raise sqlite3.DatabaseError("SQLite integrity validation failed.")
    tables = {
        row[0]
        for row in db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    if "schema_migrations" not in tables:
        raise sqlite3.DatabaseError("The file is not a CyberShield database.")
    versions = [
        row[0]
        for row in db.execute(
            "SELECT version FROM schema_migrations ORDER BY version"
        )
    ]
    if not versions or versions != list(range(1, max(versions) + 1)):
        raise sqlite3.DatabaseError("Database migration history is invalid.")
    if max(versions) > LATEST_SCHEMA_VERSION:
        raise sqlite3.DatabaseError(
            "The database schema is newer than this application."
        )


def backup_sqlite_database(source, destination):
    _validate_database(source)
    return _copy_database(source, destination)


def restore_sqlite_database(backup, destination):
    _validate_database(backup)
    return _copy_database(backup, destination)
