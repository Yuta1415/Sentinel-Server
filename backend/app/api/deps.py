"""Shared request dependencies: database session, current user, CSRF check."""

import hmac
from collections.abc import Iterator

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader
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


# Declared as a security scheme so /docs shows an "Authorize" box for the CSRF token.
csrf_header = APIKeyHeader(name="X-CSRF-Token", auto_error=False,
                           description="csrf_token from POST /api/auth/login or GET /api/auth/me")


def csrf_user(request: Request, user: User = Depends(current_user),
              sent: str | None = Security(csrf_header)) -> User:
    """current_user plus a valid X-CSRF-Token header. Use on every state-changing endpoint."""
    expected = csrf_token_for(request.app.state.settings.session_secret, request.cookies[SESSION_COOKIE])
    if not hmac.compare_digest((sent or "").encode(), expected.encode()):
        raise HTTPException(status_code=403, detail="Missing or invalid CSRF token.")
    return user
