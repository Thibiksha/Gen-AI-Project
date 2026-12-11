"""Comprehensive unit, security, generator, async, and REST API tests for IntraSocial."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api import app
from app.async_client import IntraSocialAsyncClient
from app.config import settings
from app.database import db_session, init_db
from app.decorators import (
    AuthContext,
    AuthenticationError,
    AuthorizationError,
    require_auth,
    require_role,
)
from app.generators import stream_feed_batches, stream_post_feed
from app.models import Comment, Message, Post, User
from app.security import (
    decrypt_message_e2ee,
    encrypt_message_e2ee,
    generate_user_key_bundle,
    hash_password,
    unlock_private_key,
    verify_password,
)


@pytest.fixture()
def isolated_db(tmp_path: Path):
    """Point settings.db_path to a fresh temporary SQLite database for each test."""
    original_path = settings.db_path
    test_db = tmp_path / "test_intrasocial.db"
    object.__setattr__(settings, "db_path", test_db)
    init_db(test_db)
    try:
        yield test_db
    finally:
        object.__setattr__(settings, "db_path", original_path)


def test_oop_models_validation_and_serialization() -> None:
    user = User(
        id=1,
        username="Alice.Dev",
        display_name="Alice Dev",
        role="member",
        department="Engineering",
        password_hash="secret_hash",
        encrypted_private_key_b64="secret_priv",
    )
    public = user.to_public_dict()
    assert user.username == "alice.dev"
    assert "password_hash" not in public
    assert "encrypted_private_key_b64" not in public

    user.update_profile(display_name="Alice M.", department="Platform", bio="Core backend")
    assert user.display_name == "Alice M."
    assert user.department == "Platform"

    post = Post(
        id=10,
        author_id=1,
        title="Release Notes",
        content="Deployed v1.0 on LAN.",
        tags=["#Release", "ops", "release"],
    )
    assert post.tags == ["release", "ops"]
    assert post.summary(12) == "Deployed..."

    comment = Comment(id=2, post_id=10, author_id=1, content="Looks solid.")
    assert comment.content == "Looks solid."

    with pytest.raises(ValueError):
        Message(sender_id=1, recipient_id=1, ciphertext_b64="abc", nonce_b64="xyz")


def test_decorators_enforce_auth_and_roles(isolated_db: Path) -> None:
    @require_auth
    def protected_read(auth: AuthContext) -> str:
        return f"hello:{auth.username}"

    @require_role("admin")
    def admin_only_op(auth: AuthContext) -> str:
        return "ok"

    with pytest.raises(AuthenticationError):
        protected_read(None)  # type: ignore[arg-type]

    member_ctx = AuthContext(user_id=2, username="bob", role="member")
    admin_ctx = AuthContext(user_id=1, username="admin", role="admin")

    assert protected_read(member_ctx) == "hello:bob"
    with pytest.raises(AuthorizationError):
        admin_only_op(member_ctx)
    assert admin_only_op(admin_ctx) == "ok"


def test_password_hashing_and_e2ee_round_trip() -> None:
    pw_hash, pw_salt = hash_password("StrongPass!2026")
    assert verify_password("StrongPass!2026", pw_hash, pw_salt)
    assert not verify_password("WrongPass!2026", pw_hash, pw_salt)

    alice_bundle = generate_user_key_bundle("AlicePass123")
    bob_bundle = generate_user_key_bundle("BobPass123")
    eve_bundle = generate_user_key_bundle("EvePass123")

    alice_priv = unlock_private_key(
        "AlicePass123",
        alice_bundle.encrypted_private_key_b64,
        alice_bundle.key_nonce_b64,
        alice_bundle.key_salt_b64,
    )
    bob_priv = unlock_private_key(
        "BobPass123",
        bob_bundle.encrypted_private_key_b64,
        bob_bundle.key_nonce_b64,
        bob_bundle.key_salt_b64,
    )
    eve_priv = unlock_private_key(
        "EvePass123",
        eve_bundle.encrypted_private_key_b64,
        eve_bundle.key_nonce_b64,
        eve_bundle.key_salt_b64,
    )

    secret_text = "Confidential LAN deployment key rotation at 18:00."
    ciphertext, nonce = encrypt_message_e2ee(secret_text, alice_priv, bob_bundle.public_key_b64)
    assert secret_text not in ciphertext

    # Recipient decrypts using their private key + sender's public key
    decrypted_by_bob = decrypt_message_e2ee(ciphertext, nonce, bob_priv, alice_bundle.public_key_b64)
    assert decrypted_by_bob == secret_text

    # Sender can also decrypt sent message using sender private + recipient public key
    decrypted_by_alice = decrypt_message_e2ee(
        ciphertext, nonce, alice_priv, bob_bundle.public_key_b64
    )
    assert decrypted_by_alice == secret_text

    # Third party cannot decrypt
    with pytest.raises(ValueError):
        decrypt_message_e2ee(ciphertext, nonce, eve_priv, alice_bundle.public_key_b64)


def test_generator_pagination_and_filters(isolated_db: Path) -> None:
    with TestClient(app) as client:
        login_res = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "Admin@1234"}
        )
        assert login_res.status_code == 200
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        for i in range(1, 8):
            res = client.post(
                "/api/v1/posts",
                headers=headers,
                json={
                    "title": f"Update {i}",
                    "content": f"Body number {i}",
                    "tags": ["ops"] if i % 2 == 0 else ["general"],
                    "visibility": "all",
                },
            )
            assert res.status_code == 201

    # Total posts = 1 seeded + 7 created = 8 posts; batch_size=3 -> batches of 3, 3, 2
    batches = list(stream_feed_batches(viewer_id=1, batch_size=3, db_path=isolated_db))
    assert [len(b[0]) for b in batches] == [3, 3, 2]
    assert batches[0][1] is not None
    assert batches[-1][1] is None

    ops_posts = list(
        stream_post_feed(viewer_id=1, batch_size=2, tag="ops", db_path=isolated_db)
    )
    assert len(ops_posts) == 3
    assert all("ops" in p.tags for p in ops_posts)


def test_end_to_end_api_e2ee_and_webhooks(isolated_db: Path) -> None:
    with TestClient(app) as client:
        # 1. Register two members
        r1 = client.post(
            "/api/v1/auth/register",
            json={
                "username": "alice",
                "display_name": "Alice",
                "password": "Password1!",
                "department": "Engineering",
            },
        )
        r2 = client.post(
            "/api/v1/auth/register",
            json={
                "username": "bob",
                "display_name": "Bob",
                "password": "Password2!",
                "department": "Product",
            },
        )
        assert r1.status_code == 201
        assert r2.status_code == 201
        alice_data = r1.json()
        bob_data = r2.json()

        alice_headers = {"Authorization": f"Bearer {alice_data['access_token']}"}
        bob_headers = {"Authorization": f"Bearer {bob_data['access_token']}"}

        # 2. Alice creates post, Bob likes & comments
        post_res = client.post(
            "/api/v1/posts",
            headers=alice_headers,
            json={"title": "API Spec", "content": "Review endpoints", "tags": ["api"]},
        )
        assert post_res.status_code == 201
        post_id = post_res.json()["id"]

        like_res = client.post(f"/api/v1/posts/{post_id}/like", headers=bob_headers)
        assert like_res.status_code == 200
        assert like_res.json()["likes_count"] == 1

        comment_res = client.post(
            f"/api/v1/posts/{post_id}/comments",
            headers=bob_headers,
            json={"content": "Reviewed and approved."},
        )
        assert comment_res.status_code == 201

        # 3. E2EE message from Alice to Bob; verify DB stores ciphertext only
        alice_priv = unlock_private_key(
            "Password1!",
            alice_data["key_bundle"]["encrypted_private_key_b64"],
            alice_data["key_bundle"]["key_nonce_b64"],
            alice_data["key_bundle"]["key_salt_b64"],
        )
        bob_priv = unlock_private_key(
            "Password2!",
            bob_data["key_bundle"]["encrypted_private_key_b64"],
            bob_data["key_bundle"]["key_nonce_b64"],
            bob_data["key_bundle"]["key_salt_b64"],
        )
        plaintext = "Top secret LAN credentials rotated."
        ct, nonce = encrypt_message_e2ee(
            plaintext, alice_priv, bob_data["user"]["public_key_b64"]
        )
        msg_res = client.post(
            "/api/v1/messages",
            headers=alice_headers,
            json={
                "recipient_id": bob_data["user"]["id"],
                "ciphertext_b64": ct,
                "nonce_b64": nonce,
                "sender_public_key_b64": alice_data["user"]["public_key_b64"],
            },
        )
        assert msg_res.status_code == 201

        with db_session(isolated_db) as conn:
            row = conn.execute("SELECT ciphertext_b64 FROM messages LIMIT 1").fetchone()
            assert row is not None
            assert plaintext not in row["ciphertext_b64"]

        conv_res = client.get(
            f"/api/v1/messages/conversations/{alice_data['user']['id']}",
            headers=bob_headers,
        )
        assert conv_res.status_code == 200
        msgs = conv_res.json()
        assert len(msgs) == 1
        decoded = decrypt_message_e2ee(
            msgs[0]["ciphertext_b64"],
            msgs[0]["nonce_b64"],
            bob_priv,
            msgs[0]["sender_public_key_b64"],
        )
        assert decoded == plaintext

        # 4. RBAC check: non-admin cannot issue integration keys; admin can & webhook ingests post
        deny_key = client.post(
            "/api/v1/integrations/keys", headers=alice_headers, json={"label": "Unauthorized"}
        )
        assert deny_key.status_code == 403

        admin_login = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "Admin@1234"}
        )
        admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}
        key_res = client.post(
            "/api/v1/integrations/keys", headers=admin_headers, json={"label": "CI Runner"}
        )
        assert key_res.status_code == 201
        api_key = key_res.json()["api_key"]

        ingest_res = client.post(
            "/api/v1/integrations/webhooks/ingest",
            headers={"X-API-Key": api_key},
            json={
                "title": "Nightly Build Passed",
                "content": "All 42 checks passed on LAN runner.",
                "tags": ["ci", "build"],
                "source": "ci-runner",
            },
        )
        assert ingest_res.status_code == 201
        assert ingest_res.json()["source"] == "ci-runner"


def test_async_client_concurrent_bundle_with_asgi_transport(isolated_db: Path) -> None:
    async def _run() -> dict:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as http:
            login = await http.post(
                "/api/v1/auth/login", json={"username": "admin", "password": "Admin@1234"}
            )
            assert login.status_code == 200
            token = login.json()["access_token"]
            headers = {"Authorization": f"Bearer {token}"}
            feed, users, me, unread, health = await asyncio.gather(
                http.get("/api/v1/posts", headers=headers),
                http.get("/api/v1/users", headers=headers),
                http.get("/api/v1/users/me", headers=headers),
                http.get("/api/v1/messages/unread-summary", headers=headers),
                http.get("/api/v1/integrations/health", headers=headers),
            )
            return {
                "feed": feed.json(),
                "users": users.json(),
                "me": me.json(),
                "unread": unread.json(),
                "health": health.json(),
            }

    bundle = asyncio.run(_run())
    assert bundle["me"]["username"] == "admin"
    assert bundle["health"]["status"] == "ok"
    assert len(bundle["feed"]["items"]) >= 1
    assert isinstance(IntraSocialAsyncClient(), IntraSocialAsyncClient)
