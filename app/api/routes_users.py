"""User directory, profile, and E2EE public key lookup routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Request, status

from app.core.decorators import audit_log, require_auth, require_role
from app.models.schemas import ProfileUpdateRequest, RoleUpdateRequest

router = APIRouter(prefix="/api/users", tags=["Users"])


@router.get("")
@require_auth
async def list_users(request: Request, search: Optional[str] = None) -> dict:
    """List active LAN organization members."""
    users = request.app.state.db.list_users(search=search)
    return {"users": [u.to_public_dict() for u in users]}


@router.patch("/me")
@require_auth
@audit_log("profile.update")
async def update_my_profile(request: Request, payload: ProfileUpdateRequest) -> dict:
    """Update the authenticated user's display name, department, or bio."""
    user = request.state.current_user
    updated = request.app.state.db.update_user_profile(
        username=user.username,
        display_name=payload.display_name,
        department=payload.department,
        bio=payload.bio,
    )
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    return {"user": updated.to_vault_dict()}


@router.get("/{username}")
@require_auth
async def get_user_profile(request: Request, username: str) -> dict:
    """Retrieve a member's public profile."""
    target = request.app.state.db.get_user_by_username(username)
    if target is None or not target.is_active:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    return {"user": target.to_public_dict()}


@router.get("/{username}/public-key")
@require_auth
async def get_user_public_key(request: Request, username: str) -> dict:
    """Fetch a recipient's X25519 public key and fingerprint for E2EE messaging."""
    target = request.app.state.db.get_user_by_username(username)
    if target is None or not target.is_active:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    return {
        "username": target.username,
        "display_name": target.display_name,
        "public_key_b64": target.public_key_b64,
        "key_fingerprint": target.key_fingerprint,
    }


@router.patch("/{username}/role")
@require_auth
@require_role("admin")
@audit_log("user.role.update")
async def update_member_role(
    request: Request,
    username: str,
    payload: RoleUpdateRequest,
) -> dict:
    """Update another member's role (admin only)."""
    db = request.app.state.db
    target = db.get_user_by_username(username)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    updated = db.update_user_role(target.username, payload.role)
    assert updated is not None
    return {"user": updated.to_public_dict()}
