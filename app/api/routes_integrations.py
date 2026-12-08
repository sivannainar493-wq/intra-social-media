"""External integrations, webhook registry, and admin audit routes."""

from __future__ import annotations

from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException, Request, status

from app.core.decorators import audit_log, require_auth, require_role
from app.models.domain import Post
from app.models.schemas import ExternalBroadcastRequest, WebhookCreateRequest
from app.services.integration_service import dispatch_event_webhooks

router = APIRouter(prefix="/api/integrations", tags=["Integrations & Admin"])


@router.get("/status")
@require_auth
async def integration_status(request: Request) -> dict:
    """Return platform summary and integration status."""
    db = request.app.state.db
    users = db.list_users()
    hooks = db.list_webhooks()
    return {
        "status": "operational",
        "active_users": len(users),
        "active_webhooks": sum(1 for h in hooks if h["is_active"]),
        "e2ee_protocol": "X25519 + HKDF-SHA256 + AES-256-GCM",
    }


@router.get("/webhooks")
@require_auth
@require_role("moderator", "admin")
async def list_webhooks(request: Request) -> dict:
    """List configured outbound webhooks (moderator/admin)."""
    return {"webhooks": request.app.state.db.list_webhooks()}


@router.post("/webhooks", status_code=status.HTTP_201_CREATED)
@require_auth
@require_role("admin")
@audit_log("webhook.create")
async def create_webhook(request: Request, payload: WebhookCreateRequest) -> dict:
    """Register an external REST webhook URL (admin only)."""
    parsed = urlparse(payload.target_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook target_url must be a valid http:// or https:// URL.",
        )
    hook = request.app.state.db.create_webhook(
        name=payload.name,
        target_url=payload.target_url,
        event_type=payload.event_type,
        created_by=request.state.current_user.username,
    )
    return {"webhook": hook}


@router.delete("/webhooks/{webhook_id}")
@require_auth
@require_role("admin")
@audit_log("webhook.delete")
async def delete_webhook(request: Request, webhook_id: int) -> dict:
    """Delete a registered webhook (admin only)."""
    deleted = request.app.state.db.delete_webhook(webhook_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found.")
    return {"deleted": True, "webhook_id": webhook_id}


@router.post("/broadcast", status_code=status.HTTP_201_CREATED)
@require_auth
@require_role("moderator", "admin")
@audit_log("integration.broadcast")
async def broadcast_announcement(
    request: Request,
    payload: ExternalBroadcastRequest,
) -> dict:
    """Publish an internal announcement and concurrently trigger outbound webhooks."""
    db = request.app.state.db
    user = request.state.current_user
    try:
        post = Post(
            id=None,
            author_username=user.username,
            title=payload.title,
            content=payload.content,
            category=payload.category,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    created = db.create_post(post)
    deliveries = await dispatch_event_webhooks(db, "broadcast.sent", created.to_dict())
    return {"post": created.to_dict(), "webhook_deliveries": deliveries}


@router.get("/audit-logs")
@require_auth
@require_role("admin")
async def list_audit_logs(request: Request, limit: int = 50) -> dict:
    """Return recent security and operations audit logs (admin only)."""
    safe_limit = max(1, min(limit, 200))
    return {"logs": request.app.state.db.list_audit_logs(limit=safe_limit)}
