"""Shared request dependencies: database session, current user, CSRF check."""

import hmac
from collections.abc import Iterator

from fastapi import Depends, HTTPException, Request
from sqlmodel import Session

from app.database.models import User
from app.services.auth import SESSION_COOKIE, csrf_token_for, user_for_token


def get_db(request: Request) -> Iterator[Session]:
    with Session(request.app.state.engine) as session:
        yield session


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = user_for_token(db, request.app.state.settings.session_secret, request.cookies.get(SESSION_COOKIE))
    if user is None:
        raise HTTPException(status_code=401, detail="Not logged in.")
    return user


def csrf_user(request: Request, user: User = Depends(current_user)) -> User:
    """current_user plus a valid X-CSRF-Token header. Use on every state-changing endpoint."""
    expected = csrf_token_for(request.app.state.settings.session_secret, request.cookies[SESSION_COOKIE])
    sent = request.headers.get("x-csrf-token", "")
    if not hmac.compare_digest(sent.encode(), expected.encode()):
        raise HTTPException(status_code=403, detail="Missing or invalid CSRF token.")
    return user
