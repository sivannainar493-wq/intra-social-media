"""Async httpx API client for concurrent data fetching from Streamlit."""

from __future__ import annotations

import asyncio
from typing import Any, Optional

import httpx

from app.core.e2ee import encrypt_direct_message, generate_identity_bundle
from app.models.domain import utc_now_iso


class ApiError(RuntimeError):
    """Raised when the REST API returns an error status."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(f"API Error ({status_code}): {detail}")


class AsyncIntraSocialClient:
    """Async I/O client wrapping IntraSocial REST endpoints."""

    def __init__(self, base_url: str, token: Optional[str] = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[dict[str, Any]] = None,
        client: Optional[httpx.AsyncClient] = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        if client is not None:
            resp = await client.request(
                method,
                url,
                headers=self._headers(),
                params=params,
                json=json_body,
            )
        else:
            async with httpx.AsyncClient(timeout=10.0, trust_env=False) as owned:
                resp = await owned.request(
                    method,
                    url,
                    headers=self._headers(),
                    params=params,
                    json=json_body,
                )

        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            raise ApiError(resp.status_code, str(detail))
        return resp.json()

    async def register_user(
        self,
        username: str,
        password: str,
        display_name: str,
        department: str,
        bio: str,
    ) -> tuple[dict[str, Any], str]:
        """Generate X25519 E2EE keypair locally and register the account."""
        bundle = generate_identity_bundle(password)
        data = await self._request(
            "POST",
            "/api/auth/register",
            json_body={
                "username": username,
                "password": password,
                "display_name": display_name,
                "department": department,
                "bio": bio,
                "public_key_b64": bundle.public_key_b64,
                "encrypted_private_key_b64": bundle.encrypted_private_key_b64,
                "key_salt_b64": bundle.key_salt_b64,
                "key_nonce_b64": bundle.key_nonce_b64,
                "key_fingerprint": bundle.key_fingerprint,
            },
        )
        return data, bundle.private_key_b64

    async def login(self, username: str, password: str) -> dict[str, Any]:
        """Authenticate and obtain bearer token plus encrypted private key vault."""
        return await self._request(
            "POST",
            "/api/auth/login",
            json_body={"username": username, "password": password},
        )

    async def fetch_dashboard_bundle(
        self,
        *,
        page: int = 1,
        page_size: int = 10,
        category: Optional[str] = None,
        search: Optional[str] = None,
    ) -> dict[str, Any]:
        """Concurrently fetch feed, directory, unread count, and platform status via asyncio.gather."""
        params: dict[str, Any] = {"page": page, "page_size": page_size}
        if category and category != "All":
            params["category"] = category
        if search and search.strip():
            params["search"] = search.strip()

        async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
            feed_task = self._request("GET", "/api/posts", params=params, client=client)
            users_task = self._request("GET", "/api/users", client=client)
            unread_task = self._request("GET", "/api/messages/unread/summary", client=client)
            status_task = self._request("GET", "/api/integrations/status", client=client)
            feed, users, unread, status = await asyncio.gather(
                feed_task,
                users_task,
                unread_task,
                status_task,
            )
        return {
            "feed": feed,
            "users": users.get("users", []),
            "unread": unread,
            "status": status,
        }

    async def create_post(self, title: str, content: str, category: str) -> dict[str, Any]:
        return await self._request(
            "POST",
            "/api/posts",
            json_body={"title": title, "content": content, "category": category},
        )

    async def toggle_like(self, post_id: int) -> dict[str, Any]:
        return await self._request("POST", f"/api/posts/{post_id}/like")

    async def delete_post(self, post_id: int) -> dict[str, Any]:
        return await self._request("DELETE", f"/api/posts/{post_id}")

    async def list_comments(self, post_id: int) -> list[dict[str, Any]]:
        data = await self._request("GET", f"/api/posts/{post_id}/comments")
        return data.get("comments", [])

    async def create_comment(self, post_id: int, content: str) -> dict[str, Any]:
        return await self._request(
            "POST",
            f"/api/posts/{post_id}/comments",
            json_body={"content": content},
        )

    async def delete_comment(self, comment_id: int) -> dict[str, Any]:
        return await self._request("DELETE", f"/api/comments/{comment_id}")

    async def update_profile(
        self,
        display_name: str,
        department: str,
        bio: str,
    ) -> dict[str, Any]:
        return await self._request(
            "PATCH",
            "/api/users/me",
            json_body={
                "display_name": display_name,
                "department": department,
                "bio": bio,
            },
        )

    async def update_user_role(self, username: str, role: str) -> dict[str, Any]:
        return await self._request(
            "PATCH",
            f"/api/users/{username}/role",
            json_body={"role": role},
        )

    async def fetch_conversation_and_peer_key(self, peer_username: str) -> dict[str, Any]:
        """Concurrently fetch encrypted conversation history and peer public key."""
        async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
            convo_task = self._request("GET", f"/api/messages/{peer_username}", client=client)
            key_task = self._request(
                "GET", f"/api/users/{peer_username}/public-key", client=client
            )
            convo, peer_key = await asyncio.gather(convo_task, key_task)
        return {"conversation": convo, "peer_key": peer_key}

    async def send_encrypted_dm(
        self,
        *,
        sender_username: str,
        sender_private_key_b64: str,
        sender_public_key_b64: str,
        recipient_username: str,
        recipient_public_key_b64: str,
        plaintext: str,
    ) -> dict[str, Any]:
        """Encrypt message client-side and post ciphertext envelope to the API."""
        created_at = utc_now_iso()
        encrypted = encrypt_direct_message(
            plaintext=plaintext,
            my_private_key_b64=sender_private_key_b64,
            peer_public_key_b64=recipient_public_key_b64,
            sender_username=sender_username,
            recipient_username=recipient_username,
            created_at=created_at,
        )
        return await self._request(
            "POST",
            "/api/messages",
            json_body={
                "recipient_username": recipient_username,
                "ciphertext_b64": encrypted["ciphertext_b64"],
                "nonce_b64": encrypted["nonce_b64"],
                "sender_public_key_b64": sender_public_key_b64,
                "aad": encrypted["aad"],
                "created_at": created_at,
            },
        )

    async def fetch_admin_bundle(self) -> dict[str, Any]:
        """Concurrently fetch webhooks and audit logs for admin view."""
        async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
            hooks_task = self._request("GET", "/api/integrations/webhooks", client=client)
            logs_task = self._request("GET", "/api/integrations/audit-logs", client=client)
            hooks, logs = await asyncio.gather(hooks_task, logs_task)
        return {
            "webhooks": hooks.get("webhooks", []),
            "logs": logs.get("logs", []),
        }

    async def create_webhook(self, name: str, target_url: str, event_type: str) -> dict[str, Any]:
        return await self._request(
            "POST",
            "/api/integrations/webhooks",
            json_body={"name": name, "target_url": target_url, "event_type": event_type},
        )

    async def delete_webhook(self, webhook_id: int) -> dict[str, Any]:
        return await self._request("DELETE", f"/api/integrations/webhooks/{webhook_id}")

    async def broadcast_announcement(
        self, title: str, content: str, category: str
    ) -> dict[str, Any]:
        return await self._request(
            "POST",
            "/api/integrations/broadcast",
            json_body={"title": title, "content": content, "category": category},
        )


def run_async(coro: Any) -> Any:
    """Execute an async coroutine safely from synchronous Streamlit callbacks."""
    return asyncio.run(coro)
