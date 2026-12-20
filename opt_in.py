import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Optional


@dataclass
class VerificationRequest:
    email_hash: str
    expires_at: float


_requests: dict[str, VerificationRequest] = {}


def create_verification(email: str, lifetime_seconds: int = 900) -> tuple[str, str]:
    purge_expired()
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    email_digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    _requests[digest] = VerificationRequest(
        email_hash=email_digest,
        expires_at=time.monotonic() + lifetime_seconds,
    )
    return token, email_digest


def verify_token(token: str, email: str) -> bool:
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    request = _requests.get(digest)
    if request is None:
        return False
    email_digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    if time.monotonic() >= request.expires_at:
        _requests.pop(digest, None)
        return False
    if not secrets.compare_digest(request.email_hash, email_digest):
        return False
    _requests.pop(digest, None)
    return True


def purge_expired() -> int:
    now = time.monotonic()
    expired = [token for token, request in _requests.items() if now >= request.expires_at]
    for token in expired:
        _requests.pop(token, None)
    return len(expired)
