"""Authentication, RBAC, ownership, and audit logging decorators."""

from __future__ import annotations

import functools
import inspect
from typing import Any, Callable

from fastapi import HTTPException, Request, status

from app.core.security import decode_access_token


def _extract_request(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Request:
    req = kwargs.get("request")
    if isinstance(req, Request):
        return req
    for item in args:
        if isinstance(item, Request):
            return item
    raise RuntimeError("Decorated endpoint must accept a FastAPI 'request: Request' parameter.")


async def _invoke(func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    if inspect.iscoroutinefunction(func):
        return await func(*args, **kwargs)
    return func(*args, **kwargs)


def require_auth(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator enforcing valid Bearer token authentication and active user lookup."""

    @functools.wraps(func)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        request = _extract_request(args, kwargs)
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or malformed Bearer authorization header.",
            )
        token = auth_header[7:].strip()
        settings = request.app.state.settings
        db = request.app.state.db

        try:
            payload = decode_access_token(token, settings.secret_key)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from exc

        user = db.get_user_by_username(payload["sub"])
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User account not found or inactive.",
            )

        request.state.current_user = user
        request.state.token_payload = payload
        return await _invoke(func, *args, **kwargs)

    return wrapper


def require_role(*allowed_roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing role-based access control on authenticated requests."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            request = _extract_request(args, kwargs)
            user = getattr(request.state, "current_user", None)
            if user is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required before role verification.",
                )
            if user.role not in allowed_roles:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Access denied. Required role: {', '.join(allowed_roles)}.",
                )
            return await _invoke(func, *args, **kwargs)

        return wrapper

    return decorator


def require_owner_or_role(
    owner_resolver: Callable[[Request, dict[str, Any]], str | None],
    *elevated_roles: str,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator checking resource ownership or elevated role before proceeding."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            request = _extract_request(args, kwargs)
            user = getattr(request.state, "current_user", None)
            if user is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required.",
                )
            owner_username = owner_resolver(request, kwargs)
            if owner_username is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Target resource not found.",
                )
            if user.username != owner_username and user.role not in elevated_roles:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="You do not have permission to modify this resource.",
                )
            return await _invoke(func, *args, **kwargs)

        return wrapper

    return decorator


def audit_log(action: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator recording security and operational audit events to SQLite."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            request = _extract_request(args, kwargs)
            result = await _invoke(func, *args, **kwargs)
            user = getattr(request.state, "current_user", None)
            actor = user.username if user else "anonymous"
            client_ip = request.client.host if request.client else "unknown"
            request.app.state.db.record_audit_log(
                actor_username=actor,
                action=action,
                detail=f"{request.method} {request.url.path}",
                client_ip=client_ip,
            )
            return result

        return wrapper

    return decorator
