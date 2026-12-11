"""Family accounts, managed by an admin. Members can sign in and change their own password; everything
else in this API (network monitoring, services, settings) is admin-only (see deps.admin_user).

An admin cannot disable, demote or reset the password of their own account here: that guarantees at
least one working admin remains, and their own password change goes through /api/auth/change-password,
which asks for the current password.
"""

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlmodel import Session, select

from app.api.deps import admin_user, csrf_admin, get_db
from app.api.schemas import PasswordReset, UserCreate, UserOut, UserUpdate
from app.database.models import User
from app.services import auth

router = APIRouter(prefix="/api/users", tags=["family accounts"])


def _other_user(db: Session, user_id: int, me: User) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Account not found.")
    if user.id == me.id:
        raise HTTPException(status_code=422, detail="You cannot change your own account here. Use Settings.")
    return user


@router.get("", response_model=list[UserOut])
def list_users(_user: User = Depends(admin_user), db: Session = Depends(get_db)):
    return db.exec(select(User).order_by(User.username)).all()


@router.post("", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, _user: User = Depends(csrf_admin), db: Session = Depends(get_db)):
    if not auth.USERNAME_PATTERN.fullmatch(body.username):
        raise HTTPException(status_code=422, detail="Usernames use 3-50 letters, digits, dots, dashes or underscores.")
    problem = auth.password_problem(body.password)
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    if db.exec(select(User).where(User.username == body.username)).first():
        raise HTTPException(status_code=409, detail="That username is taken.")
    user = User(username=body.username, password_hash=auth.hash_password(body.password), is_admin=body.is_admin)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: int, body: UserUpdate, me: User = Depends(csrf_admin), db: Session = Depends(get_db)):
    """Disable or enable an account, or give or take admin rights. Disabling signs the person out everywhere."""
    user = _other_user(db, user_id, me)
    if body.is_admin is not None:
        user.is_admin = body.is_admin
    if body.is_active is not None:
        user.is_active = body.is_active
    db.add(user)
    db.commit()
    if body.is_active is False:
        auth.revoke_all_sessions(db, user)
    db.refresh(user)
    return user


@router.post("/{user_id}/password", status_code=204)
def reset_password(user_id: int, body: PasswordReset, me: User = Depends(csrf_admin), db: Session = Depends(get_db)):
    """For a family member who forgot their password. Signs them out on every device."""
    user = _other_user(db, user_id, me)
    problem = auth.password_problem(body.new_password)
    if problem:
        raise HTTPException(status_code=422, detail=problem)
    auth.set_password(db, user, body.new_password)
    return Response(status_code=204)
