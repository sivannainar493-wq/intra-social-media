<<<<<<< HEAD
# IntraSocial — LAN-Based Internal Social Media Platform

IntraSocial is a self-hosted, LAN-accessible internal social network and end-to-end encrypted messaging platform built with Python, FastAPI, and Streamlit.

## Architecture & Python Concepts

- **OOP Domain Models** (`app/models/domain.py`): `User`, `Post`, `Comment`, and `Message` classes with validation, role helpers, and serialization.
- **Decorators** (`app/core/decorators.py`): `@require_auth`, `@require_role`, `@require_owner_or_role`, and `@audit_log` enforcing token authentication, RBAC, ownership checks, and audit logging.
- **Generators** (`app/services/feed_service.py`): `iter_feed_batches`, `iter_feed_posts`, and `iter_conversation_batches` for memory-efficient paginated loading.
- **Async I/O** (`app/client/async_api.py`, `app/services/integration_service.py`): Concurrent API requests (`asyncio.gather` + `httpx.AsyncClient`) and non-blocking outbound webhook dispatch.
- **REST API** (`app/api/`): FastAPI endpoints for authentication, profiles, posts, comments, ciphertext-only messages, and external integrations (`/docs`).
- **End-to-End Encryption (E2EE)** (`app/core/e2ee.py`): Client-side X25519 ECDH + HKDF-SHA256 + AES-256-GCM encryption for direct messages, with password-protected PBKDF2 + AES-GCM private key vaults.
- **Streamlit Web UI** (`app/ui/streamlit_app.py`): Clean, emoji-free, mobile-friendly interface accessible from desktop and mobile browsers on the same LAN.

## Quick Start

1. Install dependencies:
   ```powershell
   python -m pip install -r requirements.txt
   ```

2. Run the platform (REST API + Streamlit UI):
   ```powershell
   python run_intrasocial.py
   ```

3. Open the printed **LAN UI** URL (`http://<your-lan-ip>:8501`) on desktop or mobile devices on the same network.
   - The first registered account automatically receives the `admin` role.
   - REST API interactive documentation is available at `http://<your-lan-ip>:8000/docs`.

## Running Tests

```powershell
python -m pytest tests/test_domain_and_e2ee.py -v
```
=======
# intra-social-media
>>>>>>> 35acfbdc9da5263f1b22832df48d3ee0a9fbe418
