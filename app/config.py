"""Application configuration for IntraSocial."""

from __future__ import annotations

import os
import secrets
import socket
from dataclasses import dataclass
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("INTRASOCIAL_DATA_DIR", str(BASE_DIR / "data")))
DEFAULT_DB_PATH = DATA_DIR / "intrasocial.db"
SECRET_FILE_PATH = DATA_DIR / ".jwt_secret"


def _load_or_create_jwt_secret() -> str:
    env_secret = os.getenv("INTRASOCIAL_JWT_SECRET")
    if env_secret:
        return env_secret
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if SECRET_FILE_PATH.exists():
        stored = SECRET_FILE_PATH.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_urlsafe(48)
    SECRET_FILE_PATH.write_text(generated, encoding="utf-8")
    return generated


def get_lan_ip() -> str:
    """Detect the primary LAN IPv4 address for sharing on the local network."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings for IntraSocial."""

    app_name: str = "IntraSocial"
    api_host: str = os.getenv("INTRASOCIAL_API_HOST", "0.0.0.0")
    api_port: int = int(os.getenv("INTRASOCIAL_API_PORT", "8000"))
    ui_host: str = os.getenv("INTRASOCIAL_UI_HOST", "0.0.0.0")
    ui_port: int = int(os.getenv("INTRASOCIAL_UI_PORT", "8501"))
    db_path: Path = Path(os.getenv("INTRASOCIAL_DB_PATH", str(DEFAULT_DB_PATH)))
    jwt_secret: str = _load_or_create_jwt_secret()
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = int(os.getenv("INTRASOCIAL_TOKEN_TTL_MIN", "720"))
    default_page_size: int = 8
    api_base_url: str = os.getenv(
        "INTRASOCIAL_API_URL",
        f"http://127.0.0.1:{int(os.getenv('INTRASOCIAL_API_PORT', '8000'))}",
    )


settings = Settings()
