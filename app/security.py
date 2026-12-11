"""Security primitives: PBKDF2 password hashing, JWT tokens, and X25519+AES-GCM E2EE."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.config import settings


PBKDF2_ITERATIONS = 310_000
E2EE_HKDF_INFO = b"intrasocial-e2ee-dm-v1"
KEY_WRAP_INFO = b"intrasocial-keywrap-v1"


def _b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64_decode(encoded: str) -> bytes:
    return base64.b64decode(encoded.encode("ascii"))


def hash_password(password: str, salt_b64: str | None = None) -> tuple[str, str]:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = _b64_decode(salt_b64) if salt_b64 else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return _b64_encode(digest), _b64_encode(salt)


def verify_password(password: str, expected_hash_b64: str, salt_b64: str) -> bool:
    """Verify a plaintext password in constant time."""
    if not password or not expected_hash_b64 or not salt_b64:
        return False
    computed_b64, _ = hash_password_unchecked(password, salt_b64)
    return hmac.compare_digest(computed_b64, expected_hash_b64)


def hash_password_unchecked(password: str, salt_b64: str) -> tuple[str, str]:
    """Derive PBKDF2 hash without minimum length validation (for login verification)."""
    salt = _b64_decode(salt_b64)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return _b64_encode(digest), salt_b64


def create_access_token(user_id: int, username: str, role: str) -> str:
    """Create a signed JWT access token."""
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.jwt_expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token."""
    return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])


@dataclass(frozen=True)
class KeyBundle:
    """Encrypted asymmetric key pair bundle generated for a user."""

    public_key_b64: str
    encrypted_private_key_b64: str
    key_nonce_b64: str
    key_salt_b64: str


def _derive_key_wrapping_key(password: str, salt: bytes) -> bytes:
    raw = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=KEY_WRAP_INFO,
    ).derive(raw)


def generate_user_key_bundle(password: str) -> KeyBundle:
    """Generate an X25519 key pair and wrap the private key using the user's password."""
    private_key = X25519PrivateKey.generate()
    private_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    key_salt = os.urandom(16)
    wrapping_key = _derive_key_wrapping_key(password, key_salt)
    key_nonce = os.urandom(12)
    encrypted_private = AESGCM(wrapping_key).encrypt(key_nonce, private_raw, None)

    return KeyBundle(
        public_key_b64=_b64_encode(public_raw),
        encrypted_private_key_b64=_b64_encode(encrypted_private),
        key_nonce_b64=_b64_encode(key_nonce),
        key_salt_b64=_b64_encode(key_salt),
    )


def unlock_private_key(
    password: str,
    encrypted_private_key_b64: str,
    key_nonce_b64: str,
    key_salt_b64: str,
) -> str:
    """Decrypt and return the base64-encoded raw X25519 private key in memory."""
    wrapping_key = _derive_key_wrapping_key(password, _b64_decode(key_salt_b64))
    private_raw = AESGCM(wrapping_key).decrypt(
        _b64_decode(key_nonce_b64),
        _b64_decode(encrypted_private_key_b64),
        None,
    )
    return _b64_encode(private_raw)


def derive_shared_aes_key(my_private_key_b64: str, peer_public_key_b64: str) -> bytes:
    """Derive a deterministic 256-bit AES key from X25519 ECDH + sorted-public-key HKDF."""
    my_priv = X25519PrivateKey.from_private_bytes(_b64_decode(my_private_key_b64))
    my_pub_raw = my_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    peer_pub_raw = _b64_decode(peer_public_key_b64)
    peer_pub = X25519PublicKey.from_public_bytes(peer_pub_raw)
    shared_secret = my_priv.exchange(peer_pub)

    # Sort public keys so both parties derive an identical HKDF salt regardless of direction.
    ordered_pubs = sorted([my_pub_raw, peer_pub_raw])
    salt = hashlib.sha256(ordered_pubs[0] + ordered_pubs[1]).digest()

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=E2EE_HKDF_INFO,
    ).derive(shared_secret)


def encrypt_message_e2ee(
    plaintext: str,
    sender_private_key_b64: str,
    recipient_public_key_b64: str,
    associated_data: bytes | None = None,
) -> tuple[str, str]:
    """Encrypt a direct message with AES-256-GCM using the derived X25519 shared key."""
    if not plaintext.strip():
        raise ValueError("Message body cannot be empty.")
    aes_key = derive_shared_aes_key(sender_private_key_b64, recipient_public_key_b64)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext.encode("utf-8"), associated_data)
    return _b64_encode(ciphertext), _b64_encode(nonce)


def decrypt_message_e2ee(
    ciphertext_b64: str,
    nonce_b64: str,
    my_private_key_b64: str,
    peer_public_key_b64: str,
    associated_data: bytes | None = None,
) -> str:
    """Decrypt an AES-256-GCM encrypted direct message."""
    aes_key = derive_shared_aes_key(my_private_key_b64, peer_public_key_b64)
    try:
        plaintext_bytes = AESGCM(aes_key).decrypt(
            _b64_decode(nonce_b64),
            _b64_decode(ciphertext_b64),
            associated_data,
        )
    except InvalidTag as exc:
        raise ValueError("Unable to decrypt message: authentication tag mismatch.") from exc
    return plaintext_bytes.decode("utf-8")


def public_key_fingerprint(public_key_b64: str) -> str:
    """Return a human-verifiable SHA-256 fingerprint for an X25519 public key."""
    digest = hashlib.sha256(_b64_decode(public_key_b64)).hexdigest().upper()
    return ":".join(digest[i : i + 4] for i in range(0, 24, 4))


def generate_api_key() -> tuple[str, str]:
    """Generate a prefixed external integration API key and its SHA-256 hash."""
    raw_key = f"isoc_{secrets.token_urlsafe(28)}"
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    return raw_key, key_hash


def hash_api_key(raw_key: str) -> str:
    """Compute SHA-256 hash of an external integration API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
