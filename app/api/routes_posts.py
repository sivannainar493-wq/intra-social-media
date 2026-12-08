"""Feed posts and comments REST API routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.core.decorators import audit_log, require_auth, require_owner_or_role
from app.models.domain import Comment, Post
from app.models.schemas import CommentCreateRequest, PostCreateRequest
from app.services.feed_service import get_feed_page
from app.services.integration_service import dispatch_event_webhooks

router = APIRouter(prefix="/api", tags=["Posts & Comments"])


def _resolve_post_owner(request: Request, kwargs: dict) -> Optional[str]:
    post = request.app.state.db.get_post(int(kwargs["post_id"]))
    return post.author_username if post else None


def _resolve_comment_owner(request: Request, kwargs: dict) -> Optional[str]:
    comment = request.app.state.db.get_comment(int(kwargs["comment_id"]))
    return comment.author_username if comment else None


@router.get("/posts")
@require_auth
async def list_posts(
    request: Request,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=50),
    category: Optional[str] = None,
    search: Optional[str] = None,
) -> dict:
    """Return a generator-paginated feed page."""
    user = request.state.current_user
    return get_feed_page(
        db=request.app.state.db,
        viewer_username=user.username,
        page=page,
        page_size=page_size,
        category=category,
        search_query=search,
    )


@router.post("/posts", status_code=status.HTTP_201_CREATED)
@require_auth
@audit_log("post.create")
async def create_post(request: Request, payload: PostCreateRequest) -> dict:
    """Publish a new post and concurrently notify registered webhooks."""
    user = request.state.current_user
    db = request.app.state.db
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
    webhook_results = await dispatch_event_webhooks(db, "post.created", created.to_dict())
    return {"post": created.to_dict(), "webhook_deliveries": webhook_results}


@router.post("/posts/{post_id}/like")
@require_auth
async def toggle_like(request: Request, post_id: int) -> dict:
    """Toggle like state on a post for the authenticated user."""
    updated = request.app.state.db.toggle_post_like(post_id, request.state.current_user.username)
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    return {"post": updated.to_dict()}


@router.delete("/posts/{post_id}")
@require_auth
@require_owner_or_role(_resolve_post_owner, "moderator", "admin")
@audit_log("post.delete")
async def delete_post(request: Request, post_id: int) -> dict:
    """Delete a post if owned by caller or caller is moderator/admin."""
    deleted = request.app.state.db.delete_post(post_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    return {"deleted": True, "post_id": post_id}


@router.get("/posts/{post_id}/comments")
@require_auth
async def list_comments(request: Request, post_id: int) -> dict:
    """List comments for a post."""
    db = request.app.state.db
    if db.get_post(post_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    comments = db.list_comments(post_id)
    return {"comments": [c.to_dict() for c in comments]}


@router.post("/posts/{post_id}/comments", status_code=status.HTTP_201_CREATED)
@require_auth
@audit_log("comment.create")
async def create_comment(request: Request, post_id: int, payload: CommentCreateRequest) -> dict:
    """Add a comment to a post."""
    db = request.app.state.db
    user = request.state.current_user
    if db.get_post(post_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    try:
        comment = Comment(
            id=None,
            post_id=post_id,
            author_username=user.username,
            content=payload.content,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    created = db.create_comment(comment)
    return {"comment": created.to_dict()}


@router.delete("/comments/{comment_id}")
@require_auth
@require_owner_or_role(_resolve_comment_owner, "moderator", "admin")
@audit_log("comment.delete")
async def delete_comment(request: Request, comment_id: int) -> dict:
    """Delete a comment if owned by caller or caller is moderator/admin."""
    deleted = request.app.state.db.delete_comment(comment_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Comment not found.")
    return {"deleted": True, "comment_id": comment_id}
