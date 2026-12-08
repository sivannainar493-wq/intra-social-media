"""End-to-end tests for OOP models, decorators, generators, E2EE, REST API, and async client."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.client.async_api import AsyncIntraSocialClient
from app.config import Settings
from app.core.e2ee import (
    decrypt_direct_message,
    encrypt_direct_message,
    generate_identity_bundle,
    unlock_private_key,
)
from app.core.security import create_access_token, decode_access_token, hash_password, verify_password
from app.models.domain import Comment, Message, Post, User, utc_now_iso
from app.services.feed_service import get_feed_page, iter_feed_batches


def _make_test_settings(tmp_path: Path) -> Settings:
    return Settings(
        api_host="127.0.0.1",
        api_port=8000,
        ui_host="127.0.0.1",
        ui_port=8501,
        api_base_url="http://127.0.0.1:8000",
        db_path=tmp_path / "test_intrasocial.db",
        secret_key="test-secret-key-for-unit-tests-only",
        token_ttl_seconds=3600,
    )


def test_oop_models_validation_and_permissions() -> None:
    admin = User(id=1, username="Admin.One", display_name="Admin One", role="admin")
    member = User(id=2, username="member_two", display_name="Member Two", role="member")
    assert admin.username == "admin.one"
    assert admin.is_privileged() is True
    assert member.is_privileged() is False

    post = Post(id=10, author_username="member_two", title="Update", content="Hello LAN", category="Engineering")
    assert post.can_delete(member) is True
    assert post.can_delete(admin) is True

    other = User(id=3, username="other_user", display_name="Other", role="member")
    assert post.can_delete(other) is False

    comment = Comment(id=5, post_id=10, author_username="other_user", content="Looks good")
    assert comment.can_delete(other) is True
    assert comment.can_delete(member) is False

    with pytest.raises(ValueError):
        Message(
            id=None,
            sender_username="alice",
            recipient_username="alice",
            ciphertext_b64="abc",
            nonce_b64="def",
            sender_public_key_b64="ghi",
            aad="alice|alice|now",
        )


def test_password_hashing_and_jwt_tokens() -> None:
    pw_hash = hash_password("StrongPass123!")
    assert verify_password("StrongPass123!", pw_hash) is True
    assert verify_password("WrongPass123!", pw_hash) is False

    token = create_access_token("alice", "admin", "secret-123", ttl_seconds=60)
    payload = decode_access_token(token, "secret-123")
    assert payload["sub"] == "alice"
    assert payload["role"] == "admin"

    with pytest.raises(ValueError):
        decode_access_token(token, "wrong-secret")

    expired = create_access_token("alice", "admin", "secret-123", ttl_seconds=-10)
    with pytest.raises(ValueError):
        decode_access_token(expired, "secret-123")


def test_e2ee_key_vault_and_message_roundtrip() -> None:
    alice = generate_identity_bundle("AlicePass!23")
    bob = generate_identity_bundle("BobPass!23")

    unlocked_alice_priv = unlock_private_key(
        alice.encrypted_private_key_b64,
        alice.key_salt_b64,
        alice.key_nonce_b64,
        "AlicePass!23",
    )
    assert unlocked_alice_priv == alice.private_key_b64

    with pytest.raises(ValueError):
        unlock_private_key(
            alice.encrypted_private_key_b64,
            alice.key_salt_b64,
            alice.key_nonce_b64,
            "WrongPassword",
        )

    ts = utc_now_iso()
    secret_text = "Confidential LAN deployment key: 9942-ALPHA"
    enc = encrypt_direct_message(
        plaintext=secret_text,
        my_private_key_b64=alice.private_key_b64,
        peer_public_key_b64=bob.public_key_b64,
        sender_username="alice",
        recipient_username="bob",
        created_at=ts,
    )
    assert secret_text not in enc["ciphertext_b64"]

    decrypted_by_bob = decrypt_direct_message(
        ciphertext_b64=enc["ciphertext_b64"],
        nonce_b64=enc["nonce_b64"],
        aad=enc["aad"],
        my_private_key_b64=bob.private_key_b64,
        peer_public_key_b64=alice.public_key_b64,
    )
    assert decrypted_by_bob == secret_text

    # Tampered AAD must fail GCM tag verification
    with pytest.raises(ValueError):
        decrypt_direct_message(
            ciphertext_b64=enc["ciphertext_b64"],
            nonce_b64=enc["nonce_b64"],
            aad="eve|bob|tampered",
            my_private_key_b64=bob.private_key_b64,
            peer_public_key_b64=alice.public_key_b64,
        )


def test_rest_api_rbac_generators_and_e2ee_end_to_end(tmp_path: Path) -> None:
    settings = _make_test_settings(tmp_path)
    app = create_app(settings)
    client = TestClient(app)

    # Unauthenticated access is blocked by @require_auth
    assert client.get("/api/posts").status_code == 401

    alice_bundle = generate_identity_bundle("AliceStrong1!")
    bob_bundle = generate_identity_bundle("BobStrong1!")

    # Register Alice (first user -> admin)
    r_alice = client.post(
        "/api/auth/register",
        json={
            "username": "alice",
            "password": "AliceStrong1!",
            "display_name": "Alice Admin",
            "department": "Security",
            "bio": "Lead",
            "public_key_b64": alice_bundle.public_key_b64,
            "encrypted_private_key_b64": alice_bundle.encrypted_private_key_b64,
            "key_salt_b64": alice_bundle.key_salt_b64,
            "key_nonce_b64": alice_bundle.key_nonce_b64,
            "key_fingerprint": alice_bundle.key_fingerprint,
        },
    )
    assert r_alice.status_code == 201
    alice_token = r_alice.json()["access_token"]
    assert r_alice.json()["user"]["role"] == "admin"

    # Register Bob (second user -> member)
    r_bob = client.post(
        "/api/auth/register",
        json={
            "username": "bob",
            "password": "BobStrong1!",
            "display_name": "Bob Engineer",
            "department": "Engineering",
            "bio": "Backend",
            "public_key_b64": bob_bundle.public_key_b64,
            "encrypted_private_key_b64": bob_bundle.encrypted_private_key_b64,
            "key_salt_b64": bob_bundle.key_salt_b64,
            "key_nonce_b64": bob_bundle.key_nonce_b64,
            "key_fingerprint": bob_bundle.key_fingerprint,
        },
    )
    assert r_bob.status_code == 201
    bob_token = r_bob.json()["access_token"]
    assert r_bob.json()["user"]["role"] == "member"

    alice_hdr = {"Authorization": f"Bearer {alice_token}"}
    bob_hdr = {"Authorization": f"Bearer {bob_token}"}

    # RBAC @require_role("admin") blocks member from audit logs and webhook creation
    assert client.get("/api/integrations/audit-logs", headers=bob_hdr).status_code == 403
    assert client.get("/api/integrations/audit-logs", headers=alice_hdr).status_code == 200

    # Create 5 posts to test generator-backed pagination
    for idx in range(1, 6):
        res = client.post(
            "/api/posts",
            headers=alice_hdr,
            json={"title": f"Post {idx}", "content": f"Body {idx}", "category": "Engineering"},
        )
        assert res.status_code == 201

    batches = list(iter_feed_batches(app.state.db, "bob", batch_size=2))
    assert [len(b) for b in batches] == [2, 2, 1]

    page1 = get_feed_page(app.state.db, "bob", page=1, page_size=2)
    assert len(page1["items"]) == 2
    assert page1["has_more"] is True

    # Ownership decorator blocks Bob from deleting Alice's post
    first_post_id = page1["items"][0]["id"]
    assert client.delete(f"/api/posts/{first_post_id}", headers=bob_hdr).status_code == 403

    # Bob likes and comments on Alice's post
    like_res = client.post(f"/api/posts/{first_post_id}/like", headers=bob_hdr)
    assert like_res.status_code == 200
    assert like_res.json()["post"]["likes_count"] == 1

    c_res = client.post(
        f"/api/posts/{first_post_id}/comments",
        headers=bob_hdr,
        json={"content": "Reviewed and approved."},
    )
    assert c_res.status_code == 201

    # E2EE Direct Message: Alice -> Bob
    bob_key = client.get("/api/users/bob/public-key", headers=alice_hdr).json()["public_key_b64"]
    ts = utc_now_iso()
    plaintext = "Meet in server room B at 16:00."
    enc = encrypt_direct_message(
        plaintext=plaintext,
        my_private_key_b64=alice_bundle.private_key_b64,
        peer_public_key_b64=bob_key,
        sender_username="alice",
        recipient_username="bob",
        created_at=ts,
    )
    send_res = client.post(
        "/api/messages",
        headers=alice_hdr,
        json={
            "recipient_username": "bob",
            "ciphertext_b64": enc["ciphertext_b64"],
            "nonce_b64": enc["nonce_b64"],
            "sender_public_key_b64": alice_bundle.public_key_b64,
            "aad": enc["aad"],
            "created_at": ts,
        },
    )
    assert send_res.status_code == 201

    # Verify DB never contains plaintext
    with app.state.db.connection() as conn:
        raw_rows = conn.execute("SELECT ciphertext_b64, aad FROM messages").fetchall()
        assert len(raw_rows) == 1
        assert plaintext not in raw_rows[0]["ciphertext_b64"]
        assert plaintext not in raw_rows[0]["aad"]

    # Bob retrieves unread count, fetches conversation, and decrypts locally
    unread = client.get("/api/messages/unread/summary", headers=bob_hdr).json()
    assert unread["total_unread"] == 1

    convo = client.get("/api/messages/alice", headers=bob_hdr).json()
    assert len(convo["messages"]) == 1
    env = convo["messages"][0]
    decrypted = decrypt_direct_message(
        ciphertext_b64=env["ciphertext_b64"],
        nonce_b64=env["nonce_b64"],
        aad=env["aad"],
        my_private_key_b64=bob_bundle.private_key_b64,
        peer_public_key_b64=convo["peer"]["public_key_b64"],
    )
    assert decrypted == plaintext


def test_async_client_concurrent_bundle_fetch(tmp_path: Path) -> None:
    settings = _make_test_settings(tmp_path)
    app = create_app(settings)

    async def _run() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http_client:
            bundle = generate_identity_bundle("AsyncPass1!")
            reg_resp = await http_client.post(
                "/api/auth/register",
                json={
                    "username": "carol",
                    "password": "AsyncPass1!",
                    "display_name": "Carol",
                    "department": "Ops",
                    "bio": "",
                    "public_key_b64": bundle.public_key_b64,
                    "encrypted_private_key_b64": bundle.encrypted_private_key_b64,
                    "key_salt_b64": bundle.key_salt_b64,
                    "key_nonce_b64": bundle.key_nonce_b64,
                    "key_fingerprint": bundle.key_fingerprint,
                },
            )
            token = reg_resp.json()["access_token"]
            api_client = AsyncIntraSocialClient("http://testserver", token=token)

            async def _request_override(
                method: str,
                path: str,
                *,
                params=None,
                json_body=None,
                client=None,
            ):
                r = await http_client.request(
                    method,
                    path,
                    headers=api_client._headers(),
                    params=params,
                    json=json_body,
                )
                return r.json()

            api_client._request = _request_override  # type: ignore[method-assign]
            dashboard = await api_client.fetch_dashboard_bundle()
            assert "feed" in dashboard
            assert len(dashboard["users"]) == 1
            assert dashboard["unread"]["total_unread"] == 0
            assert dashboard["status"]["status"] == "operational"

    asyncio.run(_run())
