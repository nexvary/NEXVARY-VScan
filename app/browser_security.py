"""CSRF validation and revocable browser sessions."""
import hashlib
import hmac
import secrets
import time

from fastapi import HTTPException, Request
from sqlalchemy import delete
from sqlalchemy.orm import Session

from .models import LoginSession

SESSION_SECONDS = 8 * 60 * 60


def csrf_token(request: Request) -> str:
    token = request.session.get("csrf")
    if token is None:
        token = secrets.token_urlsafe(32)
        request.session["csrf"] = token
    return token


async def validate_csrf(request: Request) -> None:
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    session_token = request.session.get("csrf")
    if not session_token:
        raise HTTPException(403, "Invalid CSRF token")
    form = await request.form()
    tokens = form.getlist("csrf_token")
    if (
        len(tokens) != 1 or not isinstance(tokens[0], str)
        or not hmac.compare_digest(tokens[0].encode(), session_token.encode())
    ):
        raise HTTPException(403, "Invalid CSRF token")


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def login_session(request: Request, db: Session) -> LoginSession | None:
    token = request.session.get("login_token")
    if not token:
        return None
    record = db.get(LoginSession, _token_hash(token))
    return record if record and record.expires_at > time.time() else None


def revoke_session(request: Request, db: Session) -> None:
    token = request.session.get("login_token")
    if token:
        db.execute(delete(LoginSession).where(LoginSession.token_hash == _token_hash(token)))
    request.session.clear()


def start_session(request: Request, db: Session, user_id: int) -> None:
    revoke_session(request, db)
    now = int(time.time())
    db.execute(delete(LoginSession).where(LoginSession.expires_at <= now))
    token = secrets.token_urlsafe(32)
    db.add(LoginSession(token_hash=_token_hash(token), user_id=user_id, expires_at=now + SESSION_SECONDS))
    request.session["login_token"] = token
