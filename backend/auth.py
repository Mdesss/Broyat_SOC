import datetime as dt
import re

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, HTTPException, Path
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

import settings
from db import User, get_db

ALGORITHM = "HS256"
TOKEN_MINUTES = 60
ROLES = ("admin", "analyst", "client")
# Client id = the Wazuh group name. Wazuh allows letters, digits, "_", "-" and "." (max 255),
# so real groups like "Client_Bunna" must pass. We cap at 40 and require at least one
# non-dot character, so "." and ".." (path tricks) are always rejected.
CLIENT_NAME = r"^[A-Za-z0-9_.-]*[A-Za-z0-9_-][A-Za-z0-9_.-]*$"
CLIENT_NAME_MAX = 40


def valid_client_name(name):
    return isinstance(name, str) and len(name) <= CLIENT_NAME_MAX and re.fullmatch(CLIENT_NAME, name) is not None

ph = PasswordHasher()
# Used so a wrong username takes as long as a wrong password (no user guessing by timing).
_DUMMY_HASH = ph.hash("not-a-real-password")
oauth2 = OAuth2PasswordBearer(tokenUrl="/login")


def secret():
    s = settings.JWT_SECRET
    if len(s) < 32:
        raise RuntimeError("JWT_SECRET is missing or too short (need 32+ characters)")
    return s


def hash_password(plain):
    return ph.hash(plain)


def verify_password(plain, hashed):
    try:
        return ph.verify(hashed, plain)
    except (VerifyMismatchError, InvalidHashError):
        return False


def authenticate(db, username, password):
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        verify_password(password, _DUMMY_HASH)
        return None
    if not verify_password(password, user.password_hash) or not user.active:
        return None
    return user


def create_token(username):
    exp = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=TOKEN_MINUTES)
    return jwt.encode({"sub": username, "exp": exp}, secret(), algorithm=ALGORITHM)


def current_user(token: str = Depends(oauth2), db: Session = Depends(get_db)):
    bad = HTTPException(
        status_code=401,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, secret(), algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        raise bad
    # Re-check the database on every request, so disabling a user takes effect immediately.
    user = db.query(User).filter(User.username == payload.get("sub")).first()
    if user is None or not user.active:
        raise bad
    return user


def admin_only(user: User = Depends(current_user)):
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admins only")
    return user


def allowed_clients(user):
    return {c.client_name for c in user.clients}


def client_access(
    name: str = Path(..., pattern=CLIENT_NAME, max_length=CLIENT_NAME_MAX),
    user: User = Depends(current_user),
):
    # 404 (not 403) so people can't probe which client names exist.
    if user.role != "admin" and name not in allowed_clients(user):
        raise HTTPException(status_code=404, detail="Client not found")
    return name
