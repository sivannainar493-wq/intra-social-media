"""Authentication REST API routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, status

from app.core.decorators import audit_log, require_auth
from app.core.security import create_access_token, hash_password, verify_password
from app.models.domain import User
from app.models.schemas import LoginRequest, RegisterRequest

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(request: Request, payload: RegisterRequest) -> dict:
    """Register a new internal user with client-generated E2EE public key and encrypted vault."""
    db = request.app.state.db
    settings = request.app.state.settings

    username = payload.username.strip().lower()
    if db.get_user_by_username(username) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already registered.",
        )

    role = "admin" if db.count_users() == 0 else "member"
    try:
        pw_hash = hash_password(payload.password)
        user = User(
            id=None,
            username=username,
            display_name=payload.display_name,
            role=role,
            department=payload.department,
            bio=payload.bio,
            password_hash=pw_hash,
            public_key_b64=payload.public_key_b64,
            encrypted_private_key_b64=payload.encrypted_private_key_b64,
            key_salt_b64=payload.key_salt_b64,
            key_nonce_b64=payload.key_nonce_b64,
            key_fingerprint=payload.key_fingerprint,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    created = db.create_user(user)
    token = create_access_token(
        username=created.username,
        role=created.role,
        secret_key=settings.secret_key,
        ttl_seconds=settings.token_ttl_seconds,
    )
    client_ip = request.client.host if request.client else "unknown"
    db.record_audit_log(created.username, "auth.register", f"role={created.role}", client_ip)
    return {"access_token": token, "token_type": "bearer", "user": created.to_vault_dict()}


@router.post("/login")
async def login(request: Request, payload: LoginRequest) -> dict:
    """Authenticate a user and return a signed bearer token and encrypted key vault."""
    db = request.app.state.db
    settings = request.app.state.settings

    user = db.get_user_by_username(payload.username)
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    token = create_access_token(
        username=user.username,
        role=user.role,
        secret_key=settings.secret_key,
        ttl_seconds=settings.token_ttl_seconds,
    )
    client_ip = request.client.host if request.client else "unknown"
    db.record_audit_log(user.username, "auth.login", "session issued", client_ip)
    return {"access_token": token, "token_type": "bearer", "user": user.to_vault_dict()}


@router.get("/me")
@require_auth
@audit_log("auth.me")
async def get_current_profile(request: Request) -> dict:
    """Return the authenticated user's profile and key vault metadata."""
    return {"user": request.state.current_user.to_vault_dict()}
