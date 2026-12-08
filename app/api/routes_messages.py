"""End-to-End Encrypted (ciphertext-only) direct messaging REST routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, status

from app.core.decorators import audit_log, require_auth
from app.models.domain import Message, utc_now_iso
from app.models.schemas import EncryptedMessageCreateRequest
from app.services.feed_service import iter_conversation_batches

router = APIRouter(prefix="/api/messages", tags=["Encrypted Messages"])


@router.get("/unread/summary")
@require_auth
async def unread_summary(request: Request) -> dict:
    """Return unread message counts grouped by sender."""
    counts = request.app.state.db.get_unread_counts(request.state.current_user.username)
    return {"unread_by_sender": counts, "total_unread": sum(counts.values())}


@router.post("", status_code=status.HTTP_201_CREATED)
@require_auth
@audit_log("message.send")
async def send_encrypted_message(
    request: Request,
    payload: EncryptedMessageCreateRequest,
) -> dict:
    """Store an E2EE ciphertext envelope without ever receiving plaintext."""
    db = request.app.state.db
    sender = request.state.current_user
    recipient = db.get_user_by_username(payload.recipient_username)
    if recipient is None or not recipient.is_active:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")
    if payload.sender_public_key_b64 != sender.public_key_b64:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Sender public key does not match authenticated account.",
        )

    try:
        message = Message(
            id=None,
            sender_username=sender.username,
            recipient_username=recipient.username,
            ciphertext_b64=payload.ciphertext_b64,
            nonce_b64=payload.nonce_b64,
            sender_public_key_b64=payload.sender_public_key_b64,
            aad=payload.aad,
            created_at=payload.created_at or utc_now_iso(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    saved = db.save_encrypted_message(message)
    return {"message": saved.to_dict()}


@router.get("/{peer_username}")
@require_auth
async def get_conversation(request: Request, peer_username: str) -> dict:
    """Fetch encrypted conversation envelopes between caller and peer_username."""
    db = request.app.state.db
    user = request.state.current_user
    peer = db.get_user_by_username(peer_username)
    if peer is None or not peer.is_active:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Peer user not found.")

    envelopes: list[dict] = []
    for batch in iter_conversation_batches(db, user.username, peer.username, batch_size=50):
        envelopes.extend(msg.to_dict() for msg in batch)

    db.mark_conversation_read(reader_username=user.username, peer_username=peer.username)
    return {
        "peer": peer.to_public_dict(),
        "messages": envelopes,
    }
