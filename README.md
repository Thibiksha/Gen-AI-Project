# IntraSocial — LAN-Based Internal Social Media Platform

IntraSocial is a self-hosted, LAN-accessible internal social media platform built in Python using FastAPI, SQLite (WAL mode), X25519 + AES-256-GCM end-to-end encryption, and a responsive, emoji-free Streamlit web interface.

## Key Architecture & Python Concepts

- **OOP Domain Models (`app/models.py`)**: `BaseEntity`, `User`, `Post`, `Comment`, and `Message` classes with validation and safe serialization.
- **Decorators (`app/decorators.py`)**: `@require_auth`, `@require_role`, and `@audit_action` enforcing authentication, role-based access control (`admin`, `member`), and audit logging.
- **Generators (`app/generators.py`)**: `stream_feed_batches` and `stream_post_feed` implementing keyset (`id < cursor`) lazy pagination for constant-memory feed loading.
- **Async I/O (`app/async_client.py`)**: `IntraSocialAsyncClient` using `httpx.AsyncClient` and `asyncio.gather` for concurrent dashboard and conversation loading.
- **REST API (`app/api.py`)**: FastAPI endpoints for authentication, user profiles, posts, comments, E2EE direct messages, and external webhook ingestion (`X-API-Key`).
- **End-to-End Encryption (`app/security.py`)**:
  - Passwords hashed with PBKDF2-HMAC-SHA256 (310,000 iterations + per-user random salt).
  - Direct messages encrypted end-to-end with X25519 ECDH + HKDF-SHA256 + AES-256-GCM; private keys are encrypted at rest with a password-derived wrapping key and unlocked only inside the active user session.
- **Streamlit UI (`ui/streamlit_app.py`, `ui/styles.py`)**: Clean, minimalist, mobile-friendly interface without emojis.

## Quick Start (Windows PowerShell)

```powershell
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run automated tests
pytest -v

# 3. Start IntraSocial (REST API + Streamlit UI on LAN)
python run.py
```

### Accessing on LAN / Mobile Devices
After running `python run.py`, open the printed LAN URL (for example `http://192.168.x.x:8501`) on any phone, tablet, or workstation connected to the same local network. If Windows Defender Firewall prompts, allow Python on your Private/Local network.

### Initial Login
- **Username**: `admin`
- **Password**: `Admin@1234`

Rotate the admin password or register additional team accounts immediately after signing in.
