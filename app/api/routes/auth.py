from __future__ import annotations

from fastapi import APIRouter, Depends

from app.schemas.auth import (
    AssignActorRequest,
    AuthStatus,
    BootstrapAdminRequest,
    BulkAssignActorsRequest,
    LoginRequest,
    TokenResponse,
    UserCreate,
    UserPublic,
)
from app.services.auth_service import (
    assign_actor_to_user,
    assign_actors_to_user,
    authenticate_user,
    bootstrap_admin,
    create_access_token,
    create_user,
    get_current_user,
    list_users,
    public_user,
    require_roles,
)

router = APIRouter()


@router.get("/me", response_model=AuthStatus)
def me(current_user=Depends(get_current_user)):
    return AuthStatus(authenticated=True, user=UserPublic(**public_user(current_user)))


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest):
    user = authenticate_user(payload.email, payload.password)
    token = create_access_token(user)
    return TokenResponse(
        access_token=token,
        user_id=user.id,
        email=user.email,
        role=user.role,
    )


@router.post("/bootstrap-admin", response_model=TokenResponse)
def bootstrap_admin_route(payload: BootstrapAdminRequest):
    user = bootstrap_admin(payload.email, payload.password)
    token = create_access_token(user)
    return TokenResponse(
        access_token=token,
        user_id=user.id,
        email=user.email,
        role=user.role,
    )


@router.get("/users", response_model=list[UserPublic])
def get_users(current_user=Depends(require_roles("admin"))):
    return [UserPublic(**public_user(user)) for user in list_users()]


@router.post("/users", response_model=UserPublic)
def add_user(payload: UserCreate, current_user=Depends(require_roles("admin"))):
    user = create_user(payload.email, payload.password, payload.role)
    return UserPublic(**public_user(user))


@router.post("/assign")
def assign_actor(payload: AssignActorRequest, current_user=Depends(require_roles("admin"))):
    assign_actor_to_user(payload.actor_id, payload.user_id, current_user.id)
    return {"ok": True}


@router.post("/assign-bulk")
def assign_actor_bulk(payload: BulkAssignActorsRequest, current_user=Depends(require_roles("admin"))):
    processed = assign_actors_to_user(payload.actor_ids, payload.user_id, current_user.id)
    return {"ok": True, "processed": processed}
