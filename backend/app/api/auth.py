"""Login, logout, current user. There is no registration endpoint: users are created with
scripts/create_user.py on the PC itself."""

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlmodel import Session

from app.api.deps import csrf_user, current_user, get_db
from app.api.schemas import LoginRequest, LoginResponse
from app.database.models import User
from app.services import auth

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _client_ip(request: Request) -> str:
    # The socket address only. X-Forwarded-For is never read (see app/__main__.py: proxy headers off).
    return request.client.host if request.client else "unknown"


@router.post("/login", response_model=LoginResponse)
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    retry_after = request.app.state.login_limiter.check(_client_ip(request))
    if retry_after:
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again in a minute.",
                            headers={"Retry-After": str(int(retry_after) + 1)})

    user = auth.authenticate(db, body.username, body.password)
    if user is None:
        raise HTTPException(status_code=401, detail="Wrong username or password.")

    secret = request.app.state.settings.session_secret
    token = auth.create_session(db, secret, user)
    response.set_cookie(
        auth.SESSION_COOKIE, token,
        max_age=int(auth.SESSION_LIFETIME.total_seconds()),
        httponly=True, samesite="lax", secure=request.url.scheme == "https", path="/",
    )
    return LoginResponse(username=user.username, csrf_token=auth.csrf_token_for(secret, token))


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, _user: User = Depends(csrf_user),
           db: Session = Depends(get_db)):
    auth.revoke_session(db, request.app.state.settings.session_secret, request.cookies[auth.SESSION_COOKIE])
    response.delete_cookie(auth.SESSION_COOKIE, path="/", httponly=True, samesite="lax")
    response.status_code = 204
    return response


@router.get("/me", response_model=LoginResponse)
def me(request: Request, user: User = Depends(current_user)):
    """Who is logged in, plus the CSRF token for this session (the frontend keeps it in memory)."""
    secret = request.app.state.settings.session_secret
    return LoginResponse(username=user.username,
                         csrf_token=auth.csrf_token_for(secret, request.cookies[auth.SESSION_COOKIE]))
