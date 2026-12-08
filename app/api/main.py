"""FastAPI application factory and entrypoint."""

from __future__ import annotations

from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes_auth import router as auth_router
from app.api.routes_integrations import router as integrations_router
from app.api.routes_messages import router as messages_router
from app.api.routes_posts import router as posts_router
from app.api.routes_users import router as users_router
from app.config import Settings, get_settings
from app.db.database import DatabaseManager


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    """Build and configure the IntraSocial FastAPI application."""
    active_settings = settings or get_settings()
    db = DatabaseManager(active_settings.db_path)

    app = FastAPI(
        title="IntraSocial LAN REST API",
        description="Internal LAN social platform API with RBAC decorators, generator feeds, and E2EE messaging.",
        version="1.0.0",
    )
    app.state.settings = active_settings
    app.state.db = db

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health", tags=["System"])
    async def health() -> dict:
        return {"status": "ok", "service": "intrasocial-api"}

    app.include_router(auth_router)
    app.include_router(users_router)
    app.include_router(posts_router)
    app.include_router(messages_router)
    app.include_router(integrations_router)

    return app


app = create_app()
