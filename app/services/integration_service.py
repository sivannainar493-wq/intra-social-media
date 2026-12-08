"""Async I/O external integration and webhook dispatch service."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from app.db.database import DatabaseManager
from app.models.domain import utc_now_iso


async def _post_single_webhook(
    client: httpx.AsyncClient,
    webhook: dict[str, Any],
    payload: dict[str, Any],
) -> dict[str, Any]:
    try:
        resp = await client.post(
            webhook["target_url"],
            json={
                "event": webhook["event_type"],
                "webhook_name": webhook["name"],
                "timestamp": utc_now_iso(),
                "data": payload,
            },
        )
        return {
            "webhook_id": webhook["id"],
            "name": webhook["name"],
            "status_code": resp.status_code,
            "ok": resp.is_success,
        }
    except Exception as exc:
        return {
            "webhook_id": webhook["id"],
            "name": webhook["name"],
            "status_code": None,
            "ok": False,
            "error": str(exc),
        }


async def dispatch_event_webhooks(
    db: DatabaseManager,
    event_type: str,
    payload: dict[str, Any],
) -> list[dict[str, Any]]:
    """Concurrently send event notifications to all active webhooks for event_type."""
    hooks = db.list_webhooks(event_type=event_type)
    if not hooks:
        return []
    async with httpx.AsyncClient(timeout=4.0, trust_env=False) as client:
        tasks = [_post_single_webhook(client, hook, payload) for hook in hooks]
        return list(await asyncio.gather(*tasks))
