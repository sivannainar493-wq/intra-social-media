"""OOP domain models for IntraSocial: User, Post, Comment, and Message."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional

VALID_ROLES = ("member", "moderator", "admin")
VALID_CATEGORIES = ("General", "Engineering", "Announcements", "Operations", "Security")
USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class User:
    """Represents an internal organization member."""

    id: Optional[int]
    username: str
    display_name: str
    role: str = "member"
    department: str = "General"
    bio: str = ""
    password_hash: str = ""
    public_key_b64: str = ""
    encrypted_private_key_b64: str = ""
    key_salt_b64: str = ""
    key_nonce_b64: str = ""
    key_fingerprint: str = ""
    is_active: bool = True
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.username = self.username.strip().lower()
        self.display_name = self.display_name.strip() or self.username
        self.department = self.department.strip() or "General"
        self.bio = self.bio.strip()
        if not USERNAME_PATTERN.match(self.username):
            raise ValueError(
                "Username must be 3-32 characters (letters, numbers, '.', '_', '-')."
            )
        if self.role not in VALID_ROLES:
            raise ValueError(f"Invalid role '{self.role}'. Must be one of {VALID_ROLES}.")

    def is_privileged(self) -> bool:
        """Return True if the user holds moderator or admin privileges."""
        return self.role in ("moderator", "admin")

    def can_moderate(self, author_username: str) -> bool:
        """Return True if this user can edit/delete content owned by author_username."""
        return self.username == author_username or self.is_privileged()

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize public profile fields without secrets or private key material."""
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "role": self.role,
            "department": self.department,
            "bio": self.bio,
            "public_key_b64": self.public_key_b64,
            "key_fingerprint": self.key_fingerprint,
            "is_active": self.is_active,
            "created_at": self.created_at,
        }

    def to_vault_dict(self) -> dict[str, Any]:
        """Serialize profile plus encrypted private key vault for the owning client."""
        data = self.to_public_dict()
        data.update(
            {
                "encrypted_private_key_b64": self.encrypted_private_key_b64,
                "key_salt_b64": self.key_salt_b64,
                "key_nonce_b64": self.key_nonce_b64,
            }
        )
        return data

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "User":
        """Construct a User instance from a database mapping."""
        return cls(
            id=row["id"],
            username=row["username"],
            display_name=row["display_name"],
            role=row["role"],
            department=row["department"],
            bio=row["bio"],
            password_hash=row["password_hash"],
            public_key_b64=row["public_key_b64"],
            encrypted_private_key_b64=row["encrypted_private_key_b64"],
            key_salt_b64=row["key_salt_b64"],
            key_nonce_b64=row["key_nonce_b64"],
            key_fingerprint=row["key_fingerprint"],
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
        )


@dataclass
class Post:
    """Represents a feed post published inside the LAN platform."""

    id: Optional[int]
    author_username: str
    title: str
    content: str
    category: str = "General"
    likes_count: int = 0
    comment_count: int = 0
    liked_by_me: bool = False
    author_display_name: str = ""
    author_department: str = ""
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.author_username = self.author_username.strip().lower()
        self.title = self.title.strip()
        self.content = self.content.strip()
        self.category = self.category.strip() or "General"
        if not self.title or len(self.title) > 140:
            raise ValueError("Post title must be between 1 and 140 characters.")
        if not self.content or len(self.content) > 5000:
            raise ValueError("Post content must be between 1 and 5000 characters.")
        if self.category not in VALID_CATEGORIES:
            raise ValueError(f"Category must be one of {VALID_CATEGORIES}.")

    def can_delete(self, user: User) -> bool:
        """Check whether the given user is authorized to delete this post."""
        return user.can_moderate(self.author_username)

    def to_dict(self) -> dict[str, Any]:
        """Serialize post for API responses."""
        return {
            "id": self.id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name or self.author_username,
            "author_department": self.author_department,
            "title": self.title,
            "content": self.content,
            "category": self.category,
            "likes_count": self.likes_count,
            "comment_count": self.comment_count,
            "liked_by_me": self.liked_by_me,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_row(cls, row: Mapping[str, Any], liked_by_me: bool = False) -> "Post":
        """Construct a Post instance from a database row."""
        keys = row.keys() if hasattr(row, "keys") else ()
        return cls(
            id=row["id"],
            author_username=row["author_username"],
            title=row["title"],
            content=row["content"],
            category=row["category"],
            likes_count=int(row["likes_count"]),
            comment_count=int(row["comment_count"]) if "comment_count" in keys else 0,
            liked_by_me=liked_by_me,
            author_display_name=row["author_display_name"] if "author_display_name" in keys else "",
            author_department=row["author_department"] if "author_department" in keys else "",
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )


@dataclass
class Comment:
    """Represents a comment on a feed post."""

    id: Optional[int]
    post_id: int
    author_username: str
    content: str
    author_display_name: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.author_username = self.author_username.strip().lower()
        self.content = self.content.strip()
        if not self.content or len(self.content) > 2000:
            raise ValueError("Comment content must be between 1 and 2000 characters.")

    def can_delete(self, user: User) -> bool:
        """Check whether the given user is authorized to delete this comment."""
        return user.can_moderate(self.author_username)

    def to_dict(self) -> dict[str, Any]:
        """Serialize comment for API responses."""
        return {
            "id": self.id,
            "post_id": self.post_id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name or self.author_username,
            "content": self.content,
            "created_at": self.created_at,
        }

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "Comment":
        """Construct a Comment instance from a database row."""
        keys = row.keys() if hasattr(row, "keys") else ()
        return cls(
            id=row["id"],
            post_id=int(row["post_id"]),
            author_username=row["author_username"],
            content=row["content"],
            author_display_name=row["author_display_name"] if "author_display_name" in keys else "",
            created_at=row["created_at"],
        )


@dataclass
class Message:
    """Represents an end-to-end encrypted direct message (ciphertext-only on server)."""

    id: Optional[int]
    sender_username: str
    recipient_username: str
    ciphertext_b64: str
    nonce_b64: str
    sender_public_key_b64: str
    aad: str
    created_at: str = field(default_factory=utc_now_iso)
    read_at: Optional[str] = None

    def __post_init__(self) -> None:
        self.sender_username = self.sender_username.strip().lower()
        self.recipient_username = self.recipient_username.strip().lower()
        if not self.ciphertext_b64 or not self.nonce_b64 or not self.sender_public_key_b64:
            raise ValueError("Encrypted message requires ciphertext, nonce, and sender public key.")
        if self.sender_username == self.recipient_username:
            raise ValueError("Cannot send direct message to yourself.")

    def involves(self, username: str) -> bool:
        """Return True if username is either sender or recipient."""
        target = username.strip().lower()
        return target in (self.sender_username, self.recipient_username)

    def to_dict(self) -> dict[str, Any]:
        """Serialize encrypted message envelope (never contains plaintext)."""
        return {
            "id": self.id,
            "sender_username": self.sender_username,
            "recipient_username": self.recipient_username,
            "ciphertext_b64": self.ciphertext_b64,
            "nonce_b64": self.nonce_b64,
            "sender_public_key_b64": self.sender_public_key_b64,
            "aad": self.aad,
            "created_at": self.created_at,
            "read_at": self.read_at,
        }

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "Message":
        """Construct a Message instance from a database row."""
        return cls(
            id=row["id"],
            sender_username=row["sender_username"],
            recipient_username=row["recipient_username"],
            ciphertext_b64=row["ciphertext_b64"],
            nonce_b64=row["nonce_b64"],
            sender_public_key_b64=row["sender_public_key_b64"],
            aad=row["aad"],
            created_at=row["created_at"],
            read_at=row["read_at"],
        )
