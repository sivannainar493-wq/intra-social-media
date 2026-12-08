"""Generator-based lazy feed and encrypted conversation streaming services."""

from __future__ import annotations

from typing import Iterator, Optional

from app.db.database import DatabaseManager
from app.models.domain import Message, Post


def iter_feed_batches(
    db: DatabaseManager,
    viewer_username: str,
    batch_size: int = 10,
    category: Optional[str] = None,
    search_query: Optional[str] = None,
) -> Iterator[list[Post]]:
    """Yield batches of feed posts lazily without loading the entire table into memory."""
    offset = 0
    safe_batch = max(1, min(batch_size, 50))
    while True:
        chunk = db.fetch_posts_slice(
            viewer_username=viewer_username,
            limit=safe_batch,
            offset=offset,
            category=category,
            search_query=search_query,
        )
        if not chunk:
            break
        yield chunk
        if len(chunk) < safe_batch:
            break
        offset += safe_batch


def iter_feed_posts(
    db: DatabaseManager,
    viewer_username: str,
    batch_size: int = 10,
    category: Optional[str] = None,
    search_query: Optional[str] = None,
) -> Iterator[Post]:
    """Flatten lazy feed batches into an item-by-item Post generator."""
    for batch in iter_feed_batches(
        db=db,
        viewer_username=viewer_username,
        batch_size=batch_size,
        category=category,
        search_query=search_query,
    ):
        for post in batch:
            yield post


def get_feed_page(
    db: DatabaseManager,
    viewer_username: str,
    page: int = 1,
    page_size: int = 10,
    category: Optional[str] = None,
    search_query: Optional[str] = None,
) -> dict[str, object]:
    """Consume the feed generator up to the requested page and indicate if more batches exist."""
    safe_page = max(1, page)
    safe_size = max(1, min(page_size, 50))
    gen = iter_feed_batches(
        db=db,
        viewer_username=viewer_username,
        batch_size=safe_size,
        category=category,
        search_query=search_query,
    )
    current_batch: list[Post] = []
    for index, batch in enumerate(gen, start=1):
        if index == safe_page:
            current_batch = batch
            break

    has_more = False
    if len(current_batch) == safe_size:
        next_batch = next(gen, None)
        has_more = bool(next_batch)

    return {
        "items": [post.to_dict() for post in current_batch],
        "page": safe_page,
        "page_size": safe_size,
        "has_more": has_more,
    }


def iter_conversation_batches(
    db: DatabaseManager,
    user_a: str,
    user_b: str,
    batch_size: int = 25,
) -> Iterator[list[Message]]:
    """Lazily yield batches of encrypted messages between two users."""
    offset = 0
    safe_batch = max(1, min(batch_size, 100))
    while True:
        chunk = db.fetch_conversation_slice(
            user_a=user_a,
            user_b=user_b,
            limit=safe_batch,
            offset=offset,
        )
        if not chunk:
            break
        yield chunk
        if len(chunk) < safe_batch:
            break
        offset += safe_batch
