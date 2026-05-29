from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.config import settings
from app.db.mongo import assignments, col, users

bearer_scheme = HTTPBearer(auto_error=False)

AUTH_SECRET = str(getattr(settings, "AUTH_SECRET", "") or "").strip() or "dev-auth-secret"
PASSWORD_ITERATIONS = 120_000
TOKEN_TTL_SECONDS = 60 * 60 * 12
VALID_ROLES = {"admin", "user"}


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _json_dumps(data: Dict[str, Any]) -> str:
    return json.dumps(data, separators=(",", ":"), sort_keys=True)


def _now() -> int:
    return int(time.time())


def _normalize_email(email: str) -> str:
    return str(email or "").strip().lower()


def _normalize_role(role: str | None) -> str:
    value = str(role or "user").strip().lower()
    return value if value in VALID_ROLES else "user"


@dataclass(frozen=True)
class UserContext:
    id: int
    email: str
    role: str
    active: bool = True

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    if salt is None:
        salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${_b64encode(salt)}${_b64encode(derived)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations, salt_b64, hash_b64 = stored.split("$", 3)
    except ValueError:
        return False
    if algorithm != "pbkdf2_sha256":
        return False
    try:
        salt = _b64decode(salt_b64)
        expected = _b64decode(hash_b64)
        derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))
    except Exception:
        return False
    return secrets.compare_digest(derived, expected)


def _sign(payload: Dict[str, Any]) -> str:
    body = _b64encode(_json_dumps(payload).encode("utf-8"))
    sig = hmac.new(AUTH_SECRET.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64encode(sig)}"


def create_access_token(user: UserContext, ttl_seconds: int = TOKEN_TTL_SECONDS) -> str:
    payload = {
        "sub": user.id,
        "email": user.email,
        "role": user.role,
        "iat": _now(),
        "exp": _now() + ttl_seconds,
    }
    return _sign(payload)


def decode_access_token(token: str) -> Dict[str, Any]:
    try:
        body, sig = token.split(".", 1)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc

    expected_sig = hmac.new(AUTH_SECRET.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    try:
        provided_sig = _b64decode(sig)
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc
    if not secrets.compare_digest(expected_sig, provided_sig):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    try:
        payload = json.loads(_b64decode(body).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token") from exc

    if int(payload.get("exp") or 0) < _now():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    return payload


def _user_doc_to_context(doc: Dict[str, Any]) -> UserContext:
    return UserContext(
        id=int(doc["id"]),
        email=str(doc["email"]),
        role=str(doc.get("role") or "user"),
        active=bool(doc.get("active", True)),
    )


def get_user_by_id(user_id: int) -> Optional[UserContext]:
    doc = users().find_one({"id": int(user_id)}, {"_id": 0})
    if not doc:
        return None
    return _user_doc_to_context(doc)


def get_user_by_email(email: str) -> Optional[UserContext]:
    doc = users().find_one({"email": _normalize_email(email)}, {"_id": 0})
    if not doc:
        return None
    return _user_doc_to_context(doc)


def list_users() -> List[UserContext]:
    rows = users().find({}, {"_id": 0}).sort("id", 1)
    return [_user_doc_to_context(row) for row in rows]


def users_exist() -> bool:
    return users().find_one({}, {"_id": 1}) is not None


def _next_user_id() -> int:
    last = users().find_one(sort=[("id", -1)], projection={"id": 1})
    return int(last["id"]) + 1 if last else 1


def create_user(email: str, password: str, role: str = "user", active: bool = True) -> UserContext:
    normalized_email = _normalize_email(email)
    normalized_role = _normalize_role(role)
    if not normalized_email:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email is required")
    if len(password or "") < 10:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Password must be at least 10 characters")
    if users().find_one({"email": normalized_email}):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already exists")

    user_id = _next_user_id()
    doc = {
        "id": user_id,
        "email": normalized_email,
        "password_hash": hash_password(password),
        "role": normalized_role,
        "active": bool(active),
    }
    users().insert_one(doc)
    return _user_doc_to_context(doc)


def bootstrap_admin(email: str, password: str) -> UserContext:
    if users_exist():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Users already exist")
    return create_user(email=email, password=password, role="admin", active=True)


def authenticate_user(email: str, password: str) -> UserContext:
    doc = users().find_one({"email": _normalize_email(email)}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    if not bool(doc.get("active", True)):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User disabled")
    if not verify_password(password, str(doc.get("password_hash") or "")):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    return _user_doc_to_context(doc)


def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> UserContext:
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")

    payload = decode_access_token(credentials.credentials)
    user_id = int(payload.get("sub") or 0)
    user = get_user_by_id(user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    if not user.active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User disabled")
    return user


def require_roles(*roles: str):
    normalized = {str(role).strip().lower() for role in roles if str(role).strip()}

    def dependency(user: UserContext = Depends(get_current_user)) -> UserContext:
        if normalized and user.role not in normalized:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return user

    return dependency


def public_user(user: UserContext) -> Dict[str, Any]:
    return {"id": user.id, "email": user.email, "role": user.role, "active": user.active}


def assign_actor_to_user(actor_id: int, user_id: int, assigned_by_user_id: int) -> None:
    assignments().update_one(
        {"actor_id": int(actor_id)},
        {
            "$set": {
                "actor_id": int(actor_id),
                "user_id": int(user_id),
                "assigned_by_user_id": int(assigned_by_user_id),
                "assigned_at": _now(),
            }
        },
        upsert=True,
    )
    col().update_one(
        {"id": int(actor_id)},
        {
            "$set": {
                "assigned_to_user_id": int(user_id),
                "assigned_by_user_id": int(assigned_by_user_id),
            }
        },
    )


def assign_actors_to_user(actor_ids: List[int], user_id: int, assigned_by_user_id: int) -> int:
    processed = 0
    for actor_id in actor_ids:
        assign_actor_to_user(int(actor_id), int(user_id), int(assigned_by_user_id))
        processed += 1
    return processed
