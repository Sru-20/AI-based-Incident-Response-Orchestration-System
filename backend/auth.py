"""JWT authentication and role authorization for the control-plane API."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging

import bcrypt
import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from config import (
    AUTH_APPROVER_PASSWORD,
    AUTH_APPROVER_USERNAME,
    AUTH_VIEWER_PASSWORD,
    AUTH_VIEWER_USERNAME,
    JWT_ACCESS_TOKEN_MINUTES,
    JWT_SECRET_KEY,
)
from database import SessionLocal, get_db
from models import User

logger = logging.getLogger(__name__)
_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedUser:
    username: str
    role: str


def _password_bytes(password: str) -> bytes:
    encoded = password.encode("utf-8")
    if len(encoded) > 72:
        raise ValueError("Passwords must be at most 72 UTF-8 bytes for bcrypt")
    return encoded


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_password_bytes(password), bcrypt.gensalt()).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(_password_bytes(password), password_hash.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return False


def ensure_auth_configuration() -> None:
    if len(JWT_SECRET_KEY.encode("utf-8")) < 32:
        raise RuntimeError("JWT_SECRET_KEY must contain at least 32 bytes")
    if not AUTH_APPROVER_USERNAME or not AUTH_APPROVER_PASSWORD:
        raise RuntimeError(
            "Set AUTH_APPROVER_USERNAME and AUTH_APPROVER_PASSWORD before starting the API"
        )
    if len(AUTH_APPROVER_PASSWORD.encode("utf-8")) < 12:
        raise RuntimeError("AUTH_APPROVER_PASSWORD must be at least 12 bytes")
    if bool(AUTH_VIEWER_USERNAME) != bool(AUTH_VIEWER_PASSWORD):
        raise RuntimeError(
            "Set both AUTH_VIEWER_USERNAME and AUTH_VIEWER_PASSWORD, or neither"
        )
    if AUTH_VIEWER_PASSWORD and len(AUTH_VIEWER_PASSWORD.encode("utf-8")) < 12:
        raise RuntimeError("AUTH_VIEWER_PASSWORD must be at least 12 bytes")
    if AUTH_VIEWER_USERNAME and AUTH_VIEWER_USERNAME == AUTH_APPROVER_USERNAME:
        raise RuntimeError("Viewer and approver usernames must be different")
    for password in (AUTH_APPROVER_PASSWORD, AUTH_VIEWER_PASSWORD):
        if password:
            _password_bytes(password)


def ensure_bootstrap_users() -> None:
    """Create configured first-run accounts without resetting existing passwords."""
    users_to_create = [
        (AUTH_APPROVER_USERNAME, AUTH_APPROVER_PASSWORD, "approver"),
    ]
    if AUTH_VIEWER_USERNAME:
        users_to_create.append((AUTH_VIEWER_USERNAME, AUTH_VIEWER_PASSWORD, "viewer"))

    with SessionLocal() as db:
        for username, password, role in users_to_create:
            existing = db.query(User).filter(User.username == username).first()
            if existing is None:
                db.add(
                    User(
                        username=username,
                        password_hash=hash_password(password),
                        role=role,
                        is_active=True,
                    )
                )
            elif existing.role != role:
                existing.role = role
        db.commit()
    logger.info("Configured bootstrap authentication accounts.")


def create_access_token(username: str) -> tuple[str, int]:
    if len(JWT_SECRET_KEY.encode("utf-8")) < 32:
        raise RuntimeError("JWT_SECRET_KEY must contain at least 32 bytes")
    expires_in = JWT_ACCESS_TOKEN_MINUTES * 60
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {
            "sub": username,
            "iat": now,
            "exp": now + timedelta(seconds=expires_in),
            "iss": "incident-control-api",
        },
        JWT_SECRET_KEY,
        algorithm="HS256",
    )
    return token, expires_in


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> AuthenticatedUser:
    unauthorized = HTTPException(
        status_code=401,
        detail="Authentication required",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if credentials is None or not JWT_SECRET_KEY:
        raise unauthorized
    try:
        claims = jwt.decode(
            credentials.credentials,
            JWT_SECRET_KEY,
            algorithms=["HS256"],
            issuer="incident-control-api",
            options={"require": ["exp", "iat", "iss", "sub"]},
        )
    except jwt.InvalidTokenError:
        raise unauthorized from None

    username = claims.get("sub")
    if not isinstance(username, str) or not username:
        raise unauthorized
    user = db.query(User).filter(User.username == username).first()
    if user is None or not user.is_active:
        raise unauthorized
    return AuthenticatedUser(username=user.username, role=user.role)


def require_approver(
    user: AuthenticatedUser = Depends(get_current_user),
) -> AuthenticatedUser:
    if user.role != "approver":
        raise HTTPException(
            status_code=403,
            detail="Approver role required",
        )
    return user

