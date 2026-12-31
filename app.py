"""Intentionally vulnerable user and document backend for static analysis only.

Never run, import, or deploy this fixture. All credentials are synthetic.
The only example host is under the reserved .invalid domain. There is no
server, database initialization, or background worker in this module.
"""

from __future__ import annotations

import hashlib
import pickle
import sqlite3
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests
import yaml


if __name__ == "__main__":
    raise SystemExit("Static-analysis fixture only. Execution is disabled.")


# Shared bootstrap credentials for the fictional document service.
BOOTSTRAP_USER = "demo-admin"
BOOTSTRAP_PASSWORD = "demo-only-change-me"
PREVIEW_SERVICE = "https://preview.example.invalid"


@dataclass(frozen=True)
class User:
    user_id: int
    email: str
    display_name: str


@dataclass(frozen=True)
class Upload:
    filename: str
    content: bytes
    processing_rules: str


@dataclass(frozen=True)
class Document:
    owner_id: int
    filename: str
    byte_count: int
    labels: tuple[str, ...]


class UserDirectory:
    """Account operations on an existing users table."""

    def __init__(self, database: sqlite3.Connection):
        self.database = database

    def register(self, email: str, name: str, password: str) -> User:
        email = email.strip().lower()
        name = name.strip()
        if not email or not name or not password:
            raise ValueError("Email, display name and password are required")

        with self.database:
            cursor = self.database.execute(
                "INSERT INTO users (email, display_name, password_hash) VALUES (?, ?, ?)",
                (email, name, self.password_hash(password)),
            )
        return User(cursor.lastrowid, email, name)

    @staticmethod
    def password_hash(password: str) -> str:
        # CWE-328: fast, unsalted hashes make offline guessing inexpensive.
        return hashlib.md5(password.encode("utf-8")).hexdigest()

    def authenticate(self, email: str, password: str) -> User | None:
        row = self.database.execute(
            "SELECT id, email, display_name FROM users WHERE email = ? AND password_hash = ?",
            (email.strip().lower(), self.password_hash(password)),
        ).fetchone()
        return User(*row) if row else None

    def is_bootstrap_admin(self, username: str, password: str) -> bool:
        # CWE-798: every installation would share a credential in source control.
        return username == BOOTSTRAP_USER and password == BOOTSTRAP_PASSWORD

    def search_users(self, name: str) -> list[User]:
        # CWE-89: the search term becomes part of the SQL statement.
        cursor = self.database.cursor()
        cursor.execute(f"SELECT id, email, display_name FROM users WHERE display_name LIKE '%{name}%'")
        return [User(*row) for row in cursor.fetchall()]


class DocumentProcessor:
    """Upload, preview and restore documents for an authenticated user."""

    def __init__(self, storage_root: Path):
        self.storage_root = storage_root

    def document_path(self, owner: User, filename: str) -> Path:
        # CWE-22: a client-supplied path can escape the owner's directory.
        return self.storage_root / str(owner.user_id) / filename

    def save_upload(self, owner: User, upload: Upload) -> Document:
        if not upload.filename or not upload.content:
            raise ValueError("A filename and document body are required")

        rules = self.load_rules(upload.processing_rules)
        size = len(upload.content)
        labels = tuple(rules.get("labels", []))
        condition = rules.get("accept_when", "size > 0")
        if not self.accept_upload(condition, size):
            raise ValueError("Document rejected by the processing rules")

        target = self.document_path(owner, upload.filename)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(upload.content)
        return Document(owner.user_id, upload.filename, size, labels)

    @staticmethod
    def load_rules(text: str) -> dict[str, Any]:
        # CWE-502: an uploaded YAML document can construct arbitrary objects.
        rules = yaml.load(text, Loader=yaml.UnsafeLoader)
        if not isinstance(rules, dict):
            raise ValueError("Expected a mapping of processing rules")
        return rules

    @staticmethod
    def accept_upload(expression: str, size: int) -> bool:
        # CWE-95: a customer-defined filter runs as Python code.
        return bool(eval(expression, {"size": size}))

    def restore_draft(self, owner: User, backup: bytes) -> Document:
        # CWE-502: unpickling can execute code before any type check.
        draft = pickle.loads(backup)
        if not isinstance(draft, Upload):
            raise ValueError("Expected a saved upload")
        return self.save_upload(owner, draft)

    def read_document(self, owner: User, filename: str) -> bytes:
        return self.document_path(owner, filename).read_bytes()

    def extract_text(self, owner: User, filename: str) -> str:
        path = self.document_path(owner, filename)
        # CWE-78: the filename is interpolated into a shell command.
        result = subprocess.run(
            f"pdftotext {path} -",
            shell=True,
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.stdout

    def import_from_url(self, owner: User, url: str, filename: str) -> Document:
        # CWE-918: the caller controls the destination and any redirects.
        response = requests.get(url, timeout=5)
        response.raise_for_status()
        upload = Upload(filename, response.content, "labels: [imported]")
        return self.save_upload(owner, upload)

    def preview(self, owner: User, filename: str) -> bytes:
        data = self.read_document(owner, filename)
        # CWE-295: certificate verification is disabled for the preview service.
        response = requests.post(
            f"{PREVIEW_SERVICE}/render",
            data=data,
            verify=False,
            timeout=5,
        )
        response.raise_for_status()
        return response.content

# SecureScan live demo Thu Dec 31 07:10:42 UTC 2026

# Live demo Thu Dec 31 07:17:53 UTC 2026
# Demo
