import hashlib
import os
import secrets
import sqlite3
import time
from dataclasses import dataclass


@dataclass
class VerificationRequest:
    email_hash: str
    expires_at: float


_requests: dict[str, VerificationRequest] = {}
OPT_IN_DB = os.getenv("OPT_IN_DB", "").strip()


def _connection():
    connection = sqlite3.connect(OPT_IN_DB or ":memory:", timeout=5)
    connection.execute(
        "CREATE TABLE IF NOT EXISTS verification_requests "
        "(token_hash TEXT PRIMARY KEY, email_hash TEXT NOT NULL, expires_at REAL NOT NULL)"
    )
    return connection


def create_verification(email: str, lifetime_seconds: int = 900) -> tuple[str, str]:
    purge_expired()
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    email_digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    expires_at = time.time() + lifetime_seconds
    if OPT_IN_DB:
        with _connection() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO verification_requests "
                "(token_hash, email_hash, expires_at) VALUES (?, ?, ?)",
                (digest, email_digest, expires_at),
            )
            connection.commit()
    else:
        _requests[digest] = VerificationRequest(
            email_hash=email_digest,
            expires_at=expires_at,
        )
    return token, email_digest


def verify_token(token: str, email: str) -> bool:
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    email_digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    if OPT_IN_DB:
        with _connection() as connection:
            row = connection.execute(
                "SELECT email_hash, expires_at FROM verification_requests "
                "WHERE token_hash = ?",
                (digest,),
            ).fetchone()
            if row is None:
                return False
            stored_email_hash, expires_at = row
            if time.time() >= expires_at:
                connection.execute(
                    "DELETE FROM verification_requests WHERE token_hash = ?",
                    (digest,),
                )
                connection.commit()
                return False
            if not secrets.compare_digest(stored_email_hash, email_digest):
                return False
            connection.execute(
                "DELETE FROM verification_requests WHERE token_hash = ?",
                (digest,),
            )
            connection.commit()
            return True

    request = _requests.get(digest)
    if request is None:
        return False
    if time.time() >= request.expires_at:
        _requests.pop(digest, None)
        return False
    if not secrets.compare_digest(request.email_hash, email_digest):
        return False
    _requests.pop(digest, None)
    return True


def purge_expired() -> int:
    now = time.time()
    if OPT_IN_DB:
        with _connection() as connection:
            cursor = connection.execute(
                "DELETE FROM verification_requests WHERE expires_at <= ?",
                (now,),
            )
            connection.commit()
            return cursor.rowcount
    expired = [token for token, request in _requests.items() if now >= request.expires_at]
    for token in expired:
        _requests.pop(token, None)
    return len(expired)
