"""Passwords, login sessions, CSRF tokens and the login rate limiter.

- Passwords: Argon2id (argon2-cffi defaults).
- Session token: 256 random bits, sent only in an HttpOnly cookie. The database stores
  HMAC-SHA256(SESSION_SECRET, token), so a copied database cannot be used to log in.
- CSRF token: HMAC-SHA256(SESSION_SECRET, "csrf:" + token). The frontend keeps it in memory
  (never localStorage) and sends it as the X-CSRF-Token header on every state-changing request.
"""

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlmodel import Session, select

from app.database.engine import utcnow
from app.database.models import User, UserSession

SESSION_COOKIE = "hns_session"
SESSION_LIFETIME = timedelta(hours=8)
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_.-]{3,50}")
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 1024

_hasher = PasswordHasher()
# Verified when the username does not exist, so a wrong username takes as long as a wrong password.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def password_problem(password: str) -> str | None:
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if len(password) > MAX_PASSWORD_LENGTH:
        return "Password is too long."
    return None


def authenticate(session: Session, username: str, password: str) -> User | None:
    user = session.exec(select(User).where(User.username == username)).first()
    try:
        _hasher.verify(user.password_hash if user else _DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return None
    if user is None or not user.is_active:
        return None
    if _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = _hasher.hash(password)
        session.add(user)
        session.commit()
    return user


def hash_token(secret: str, token: str) -> str:
    return hmac.new(secret.encode(), token.encode(), hashlib.sha256).hexdigest()


def csrf_token_for(secret: str, token: str) -> str:
    return hmac.new(secret.encode(), b"csrf:" + token.encode(), hashlib.sha256).hexdigest()


def create_session(session: Session, secret: str, user: User) -> str:
    """Start a login session. Returns the raw token for the cookie; only its hash is stored."""
    token = secrets.token_urlsafe(32)
    now = utcnow()
    session.add(UserSession(token_hash=hash_token(secret, token), user_id=user.id,
                            created_at=now, expires_at=now + SESSION_LIFETIME))
    session.commit()
    return token


def user_for_token(session: Session, secret: str, token: str | None) -> User | None:
    """The user of a valid, unexpired, unrevoked session, or None."""
    if not token or len(token) > 200:
        return None
    row = session.get(UserSession, hash_token(secret, token))
    if row is None or row.revoked_at is not None or row.expires_at <= utcnow():
        return None
    user = session.get(User, row.user_id)
    return user if user is not None and user.is_active else None


def revoke_session(session: Session, secret: str, token: str) -> None:
    row = session.get(UserSession, hash_token(secret, token))
    if row is not None and row.revoked_at is None:
        row.revoked_at = utcnow()
        session.add(row)
        session.commit()


def set_password(session: Session, user: User, new_password: str) -> None:
    """An admin resetting someone else's password: also signs out all of that user's sessions."""
    user.password_hash = hash_password(new_password)
    session.add(user)
    revoke_all_sessions(session, user)


def revoke_all_sessions(session: Session, user: User) -> None:
    now = utcnow()
    for row in session.exec(select(UserSession).where(UserSession.user_id == user.id,
                                                      UserSession.revoked_at.is_(None))):
        row.revoked_at = now
        session.add(row)
    session.commit()


def change_password(session: Session, secret: str, user: User, new_password: str, keep_token: str) -> None:
    """Set a new password and sign out every other session of this user (the current one stays)."""
    user.password_hash = hash_password(new_password)
    session.add(user)
    keep = hash_token(secret, keep_token)
    now = utcnow()
    for row in session.exec(select(UserSession).where(UserSession.user_id == user.id,
                                                      UserSession.revoked_at.is_(None))):
        if row.token_hash != keep:
            row.revoked_at = now
            session.add(row)
    session.commit()


class LoginRateLimiter:
    """At most `limit` login attempts per `window` seconds per client IP (in memory).

    ponytail: per-process memory; resets on restart, fine for a single local process.
    """

    def __init__(self, limit: int = 5, window: float = 60.0):
        self.limit, self.window = limit, window
        self._attempts: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, client_ip: str) -> float:
        """Record an attempt. Returns 0 if allowed, else seconds until the next attempt is allowed."""
        now = time.monotonic()
        with self._lock:
            attempts = self._attempts[client_ip]
            while attempts and now - attempts[0] >= self.window:
                attempts.popleft()
            if len(attempts) >= self.limit:
                return self.window - (now - attempts[0])
            attempts.append(now)
            return 0
