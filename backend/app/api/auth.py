"""Login, logout, current user. There is no self-registration: the first admin is created with
scripts/create_user.py on the PC itself, family members by an admin on the Family page (api/users.py)."""

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlmodel import Session

from app.api.deps import csrf_user, current_user, get_db
from app.api.schemas import ChangePasswordRequest, LoginRequest, LoginResponse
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
    return LoginResponse(username=user.username, is_admin=user.is_admin, csrf_token=auth.csrf_token_for(secret, token))


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, _user: User = Depends(csrf_user),
           db: Session = Depends(get_db)):
    auth.revoke_session(db, request.app.state.settings.session_secret, request.cookies[auth.SESSION_COOKIE])
    response.delete_cookie(auth.SESSION_COOKIE, path="/", httponly=True, samesite="lax")
    response.status_code = 204
    return response


@router.post("/change-password", status_code=204)
def change_password(body: ChangePasswordRequest, request: Request, user: User = Depends(csrf_user),
                    db: Session = Depends(get_db)):
    """Needs the current password. Shares the login rate limit, so it cannot be used to guess passwords."""
    retry_after = request.app.state.login_limiter.check(_client_ip(request))
    if retry_after:
        raise HTTPException(status_code=429, detail="Too many attempts. Try again in a minute.",
                            headers={"Retry-After": str(int(retry_after) + 1)})
    if auth.authenticate(db, user.username, body.current_password) is None:
        raise HTTPException(status_code=422, detail="Your current password is not correct.")
    problem = auth.password_problem(body.new_password)
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    if body.new_password == body.current_password:
        raise HTTPException(status_code=422, detail="Choose a password that is different from the current one.")
    auth.change_password(db, request.app.state.settings.session_secret, user, body.new_password,
                         request.cookies[auth.SESSION_COOKIE])
    return Response(status_code=204)


@router.get("/me", response_model=LoginResponse)
def me(request: Request, user: User = Depends(current_user)):
    """Who is logged in, plus the CSRF token for this session (the frontend keeps it in memory)."""
    secret = request.app.state.settings.session_secret
    return LoginResponse(username=user.username, is_admin=user.is_admin,
                         csrf_token=auth.csrf_token_for(secret, request.cookies[auth.SESSION_COOKIE]))
