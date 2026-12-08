"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _load_or_create_secret(base_dir: Path) -> str:
    env_secret = os.getenv("INTRASOCIAL_SECRET_KEY", "").strip()
    if env_secret and env_secret != "change-this-in-production-for-persistent-sessions":
        return env_secret
    secret_file = base_dir / ".intrasocial_secret"
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_urlsafe(48)
    secret_file.write_text(generated, encoding="utf-8")
    return generated


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings for IntraSocial."""

    api_host: str
    api_port: int
    ui_host: str
    ui_port: int
    api_base_url: str
    db_path: Path
    secret_key: str
    token_ttl_seconds: int
    default_feed_batch_size: int = 10


def get_settings() -> Settings:
    """Return active Settings resolved from environment and defaults."""
    api_host = os.getenv("INTRASOCIAL_API_HOST", "0.0.0.0")
    api_port = int(os.getenv("INTRASOCIAL_API_PORT", "8000"))
    ui_host = os.getenv("INTRASOCIAL_UI_HOST", "0.0.0.0")
    ui_port = int(os.getenv("INTRASOCIAL_UI_PORT", "8501"))
    api_base_url = os.getenv("INTRASOCIAL_API_URL", f"http://127.0.0.1:{api_port}")

    raw_db = os.getenv("INTRASOCIAL_DB_PATH", "intrasocial.db")
    db_path = Path(raw_db)
    if not db_path.is_absolute():
        db_path = BASE_DIR / db_path

    secret_key = _load_or_create_secret(BASE_DIR)
    token_ttl_seconds = int(os.getenv("INTRASOCIAL_TOKEN_TTL_SECONDS", "43200"))

    return Settings(
        api_host=api_host,
        api_port=api_port,
        ui_host=ui_host,
        ui_port=ui_port,
        api_base_url=api_base_url.rstrip("/"),
        db_path=db_path,
        secret_key=secret_key,
        token_ttl_seconds=token_ttl_seconds,
    )
