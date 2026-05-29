from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field


class UserCreate(BaseModel):
    email: str
    password: str
    role: str = "user"


class LoginRequest(BaseModel):
    email: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user_id: int
    email: str
    role: str


class UserPublic(BaseModel):
    id: int
    email: str
    role: str
    active: bool = True


class AssignActorRequest(BaseModel):
    actor_id: int
    user_id: int


class BulkAssignActorsRequest(BaseModel):
    actor_ids: List[int] = Field(default_factory=list)
    user_id: int


class BootstrapAdminRequest(BaseModel):
    email: str
    password: str


class AssignmentPublic(BaseModel):
    actor_id: int
    user_id: int
    assigned_by_user_id: Optional[int] = None
    assigned_at: Optional[str] = None


class AuthStatus(BaseModel):
    authenticated: bool
    user: Optional[UserPublic] = None
    available_roles: List[str] = Field(default_factory=lambda: ["admin", "user"])
