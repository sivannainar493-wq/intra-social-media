"""Pydantic request and response schemas for the IntraSocial REST API."""

from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=8, max_length=128)
    display_name: str = Field(..., min_length=1, max_length=64)
    department: str = Field(default="General", max_length=64)
    bio: str = Field(default="", max_length=300)
    public_key_b64: str = Field(..., min_length=16)
    encrypted_private_key_b64: str = Field(..., min_length=16)
    key_salt_b64: str = Field(..., min_length=8)
    key_nonce_b64: str = Field(..., min_length=8)
    key_fingerprint: str = Field(..., min_length=8)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=1, max_length=128)


class ProfileUpdateRequest(BaseModel):
    display_name: Optional[str] = Field(default=None, min_length=1, max_length=64)
    department: Optional[str] = Field(default=None, min_length=1, max_length=64)
    bio: Optional[str] = Field(default=None, max_length=300)


class RoleUpdateRequest(BaseModel):
    role: str = Field(..., pattern="^(member|moderator|admin)$")


class PostCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=140)
    content: str = Field(..., min_length=1, max_length=5000)
    category: str = Field(default="General", max_length=32)


class CommentCreateRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=2000)


class EncryptedMessageCreateRequest(BaseModel):
    recipient_username: str = Field(..., min_length=3, max_length=32)
    ciphertext_b64: str = Field(..., min_length=8)
    nonce_b64: str = Field(..., min_length=8)
    sender_public_key_b64: str = Field(..., min_length=16)
    aad: str = Field(..., min_length=3, max_length=256)
    created_at: Optional[str] = None


class WebhookCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=64)
    target_url: str = Field(..., min_length=8, max_length=512)
    event_type: str = Field(default="post.created", max_length=64)


class ExternalBroadcastRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=140)
    content: str = Field(..., min_length=1, max_length=3000)
    category: str = Field(default="Announcements", max_length=32)
