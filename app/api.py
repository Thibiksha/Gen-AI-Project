"""FastAPI REST API for IntraSocial LAN internal social media platform."""

from __future__ import annotations

import json
import sqlite3
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.config import get_lan_ip, settings
from app.database import (
    db_session,
    init_db,
    record_audit,
    row_to_comment,
    row_to_message,
    row_to_post,
    row_to_user,
)
from app.decorators import (
    AuthContext,
    AuthenticationError,
    AuthorizationError,
    audit_action,
    require_auth,
    require_role,
)
from app.generators import stream_feed_batches
from app.models import Comment, Message, Post, User, utc_now_iso
from app.security import (
    create_access_token,
    generate_api_key,
    generate_user_key_bundle,
    hash_api_key,
    hash_password,
    public_key_fingerprint,
    verify_password,
)


# ---------------------------------------------------------------------------
# Pydantic Request Schemas
# ---------------------------------------------------------------------------


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32, pattern=r"^[a-zA-Z0-9_.-]+$")
    display_name: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)
    department: str = Field(default="General", min_length=2, max_length=64)
    bio: str = Field(default="", max_length=300)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class ProfileUpdateRequest(BaseModel):
    display_name: str = Field(..., min_length=2, max_length=64)
    department: str = Field(..., min_length=2, max_length=64)
    bio: str = Field(default="", max_length=300)


class RoleUpdateRequest(BaseModel):
    role: str = Field(..., pattern=r"^(admin|member)$")
    is_active: bool = True


class CreatePostRequest(BaseModel):
    title: str = Field(..., min_length=2, max_length=140)
    content: str = Field(..., min_length=1, max_length=4000)
    tags: list[str] = Field(default_factory=list, max_length=8)
    visibility: str = Field(default="all", pattern=r"^(all|department)$")


class CreateCommentRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=1000)


class CreateMessageRequest(BaseModel):
    recipient_id: int = Field(..., gt=0)
    ciphertext_b64: str = Field(..., min_length=1)
    nonce_b64: str = Field(..., min_length=1)
    sender_public_key_b64: str = Field(..., min_length=1)


class CreateIntegrationKeyRequest(BaseModel):
    label: str = Field(..., min_length=2, max_length=64)


class WebhookIngestRequest(BaseModel):
    title: str = Field(..., min_length=2, max_length=140)
    content: str = Field(..., min_length=1, max_length=4000)
    tags: list[str] = Field(default_factory=lambda: ["integration"])
    source: str = Field(default="webhook", min_length=2, max_length=48)


# ---------------------------------------------------------------------------
# Decorated Service Operations
# ---------------------------------------------------------------------------


@require_auth
def _service_get_feed(
    auth: AuthContext,
    *,
    limit: int,
    cursor: int | None,
    tag: str | None,
    search: str | None,
) -> dict[str, Any]:
    gen = stream_feed_batches(
        viewer_id=auth.user_id,
        viewer_department=auth.department,
        batch_size=limit,
        start_cursor=cursor,
        tag=tag,
        search=search,
    )
    try:
        posts, next_cursor = next(gen)
    except StopIteration:
        posts, next_cursor = [], None
    return {
        "items": [post.to_dict() for post in posts],
        "next_cursor": next_cursor,
        "has_more": next_cursor is not None,
    }


@require_auth
@audit_action("post.create")
def _service_create_post(
    auth: AuthContext,
    *,
    title: str,
    content: str,
    tags: list[str],
    visibility: str,
    source: str = "web",
) -> dict[str, Any]:
    post = Post(
        author_id=auth.user_id,
        author_username=auth.username,
        title=title,
        content=content,
        tags=tags,
        visibility=visibility,
        source=source,
    )
    now = utc_now_iso()
    with db_session() as conn:
        cursor = conn.execute(
            """
            INSERT INTO posts (author_id, title, content, tags_json, visibility, source, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                auth.user_id,
                post.title,
                post.content,
                json.dumps(post.tags),
                post.visibility,
                post.source,
                now,
            ),
        )
        post_id = cursor.lastrowid
        row = conn.execute(
            """
            SELECT
                p.id, p.author_id, u.username AS author_username,
                u.display_name AS author_display_name,
                u.department AS author_department,
                p.title, p.content, p.tags_json, p.visibility, p.source, p.created_at,
                0 AS likes_count, 0 AS comments_count, 0 AS liked_by_me
            FROM posts p
            JOIN users u ON u.id = p.author_id
            WHERE p.id = ?
            """,
            (post_id,),
        ).fetchone()
    return row_to_post(row).to_dict()


@require_auth
def _service_toggle_like(auth: AuthContext, *, post_id: int) -> dict[str, Any]:
    with db_session() as conn:
        exists = conn.execute("SELECT id FROM posts WHERE id = ?", (post_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
        liked = conn.execute(
            "SELECT 1 FROM post_likes WHERE post_id = ? AND user_id = ?",
            (post_id, auth.user_id),
        ).fetchone()
        if liked:
            conn.execute(
                "DELETE FROM post_likes WHERE post_id = ? AND user_id = ?",
                (post_id, auth.user_id),
            )
            now_liked = False
        else:
            conn.execute(
                "INSERT INTO post_likes (post_id, user_id, created_at) VALUES (?, ?, ?)",
                (post_id, auth.user_id, utc_now_iso()),
            )
            now_liked = True
        count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM post_likes WHERE post_id = ?",
            (post_id,),
        ).fetchone()["cnt"]
    return {"post_id": post_id, "liked_by_me": now_liked, "likes_count": count}


@require_auth
@audit_action("post.delete")
def _service_delete_post(auth: AuthContext, *, post_id: int) -> dict[str, Any]:
    with db_session() as conn:
        row = conn.execute("SELECT id, author_id FROM posts WHERE id = ?", (post_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
        if row["author_id"] != auth.user_id and auth.role != "admin":
            raise AuthorizationError("Only the post author or an administrator can delete this post.")
        conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    return {"deleted": True, "post_id": post_id}


@require_auth
def _service_list_comments(auth: AuthContext, *, post_id: int) -> list[dict[str, Any]]:
    with db_session() as conn:
        exists = conn.execute("SELECT id FROM posts WHERE id = ?", (post_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
        rows = conn.execute(
            """
            SELECT
                c.id, c.post_id, c.author_id, u.username AS author_username,
                u.display_name AS author_display_name, c.content, c.created_at
            FROM comments c
            JOIN users u ON u.id = c.author_id
            WHERE c.post_id = ?
            ORDER BY c.id ASC
            """,
            (post_id,),
        ).fetchall()
    return [row_to_comment(row).to_dict() for row in rows]


@require_auth
@audit_action("comment.create")
def _service_create_comment(auth: AuthContext, *, post_id: int, content: str) -> dict[str, Any]:
    comment = Comment(post_id=post_id, author_id=auth.user_id, content=content)
    now = utc_now_iso()
    with db_session() as conn:
        exists = conn.execute("SELECT id FROM posts WHERE id = ?", (post_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
        cursor = conn.execute(
            """
            INSERT INTO comments (post_id, author_id, content, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (post_id, auth.user_id, comment.content, now),
        )
        row = conn.execute(
            """
            SELECT
                c.id, c.post_id, c.author_id, u.username AS author_username,
                u.display_name AS author_display_name, c.content, c.created_at
            FROM comments c
            JOIN users u ON u.id = c.author_id
            WHERE c.id = ?
            """,
            (cursor.lastrowid,),
        ).fetchone()
    return row_to_comment(row).to_dict()


@require_auth
def _service_send_message(auth: AuthContext, payload: CreateMessageRequest) -> dict[str, Any]:
    with db_session() as conn:
        recipient = conn.execute(
            "SELECT id, username, public_key_b64, is_active FROM users WHERE id = ?",
            (payload.recipient_id,),
        ).fetchone()
        if not recipient or not bool(recipient["is_active"]):
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")

        msg = Message(
            sender_id=auth.user_id,
            recipient_id=payload.recipient_id,
            sender_username=auth.username,
            recipient_username=recipient["username"],
            ciphertext_b64=payload.ciphertext_b64,
            nonce_b64=payload.nonce_b64,
            sender_public_key_b64=payload.sender_public_key_b64,
            recipient_public_key_b64=recipient["public_key_b64"],
        )
        now = utc_now_iso()
        cursor = conn.execute(
            """
            INSERT INTO messages (
                sender_id, recipient_id, ciphertext_b64, nonce_b64,
                sender_public_key_b64, recipient_public_key_b64, is_read, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                msg.sender_id,
                msg.recipient_id,
                msg.ciphertext_b64,
                msg.nonce_b64,
                msg.sender_public_key_b64,
                msg.recipient_public_key_b64,
                now,
            ),
        )
        row = conn.execute(
            """
            SELECT
                m.*, s.username AS sender_username, r.username AS recipient_username
            FROM messages m
            JOIN users s ON s.id = m.sender_id
            JOIN users r ON r.id = m.recipient_id
            WHERE m.id = ?
            """,
            (cursor.lastrowid,),
        ).fetchone()
    return row_to_message(row).to_dict()


@require_auth
def _service_get_conversation(auth: AuthContext, *, peer_id: int) -> list[dict[str, Any]]:
    with db_session() as conn:
        peer = conn.execute("SELECT id FROM users WHERE id = ?", (peer_id,)).fetchone()
        if not peer:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Peer user not found.")
        conn.execute(
            """
            UPDATE messages
            SET is_read = 1
            WHERE sender_id = ? AND recipient_id = ? AND is_read = 0
            """,
            (peer_id, auth.user_id),
        )
        rows = conn.execute(
            """
            SELECT
                m.*, s.username AS sender_username, r.username AS recipient_username
            FROM messages m
            JOIN users s ON s.id = m.sender_id
            JOIN users r ON r.id = m.recipient_id
            WHERE (m.sender_id = ? AND m.recipient_id = ?)
               OR (m.sender_id = ? AND m.recipient_id = ?)
            ORDER BY m.id ASC
            """,
            (auth.user_id, peer_id, peer_id, auth.user_id),
        ).fetchall()
    return [row_to_message(row).to_dict() for row in rows]


@require_role("admin")
@audit_action("user.role_update")
def _service_update_user_role(
    auth: AuthContext, *, target_user_id: int, role: str, is_active: bool
) -> dict[str, Any]:
    if target_user_id == auth.user_id and not is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own active session.",
        )
    with db_session() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
        conn.execute(
            "UPDATE users SET role = ?, is_active = ? WHERE id = ?",
            (role, 1 if is_active else 0, target_user_id),
        )
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
    user = row_to_user(updated).to_public_dict()
    user["fingerprint"] = public_key_fingerprint(user["public_key_b64"])
    return user


@require_role("admin")
@audit_action("integration.key_create")
def _service_create_integration_key(auth: AuthContext, *, label: str) -> dict[str, Any]:
    raw_key, key_hash = generate_api_key()
    now = utc_now_iso()
    with db_session() as conn:
        cursor = conn.execute(
            """
            INSERT INTO integration_keys (label, key_hash, created_by, is_active, created_at)
            VALUES (?, ?, ?, 1, ?)
            """,
            (label.strip(), key_hash, auth.user_id, now),
        )
    return {
        "id": cursor.lastrowid,
        "label": label.strip(),
        "api_key": raw_key,
        "created_at": now,
    }


@require_role("admin")
def _service_list_integration_keys(auth: AuthContext) -> list[dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT k.id, k.label, k.is_active, k.created_at, u.username AS created_by
            FROM integration_keys k
            JOIN users u ON u.id = k.created_by
            ORDER BY k.id DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


@require_role("admin")
def _service_list_audit_logs(auth: AuthContext, *, limit: int = 30) -> list[dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT id, actor_id, actor_username, action, detail, created_at
            FROM audit_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


# ---------------------------------------------------------------------------
# FastAPI Dependencies & Application
# ---------------------------------------------------------------------------


def get_current_auth(authorization: str | None = Header(default=None)) -> AuthContext:
    """Extract and verify Bearer JWT token into an AuthContext."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Bearer token.",
        )
    token = authorization.split(" ", 1)[1].strip()
    try:
        return AuthContext.from_token(token)
    except AuthenticationError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="IntraSocial REST API",
    description="LAN-based internal social media platform with E2EE direct messaging.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _handle_domain_errors(exc: Exception) -> None:
    if isinstance(exc, AuthenticationError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    if isinstance(exc, AuthorizationError):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    if isinstance(exc, ValueError):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    raise exc


# ---------------------------------------------------------------------------
# Authentication Endpoints
# ---------------------------------------------------------------------------


@app.post("/api/v1/auth/register", status_code=status.HTTP_201_CREATED)
def register_user(payload: RegisterRequest) -> dict[str, Any]:
    init_db()
    clean_username = payload.username.strip().lower()
    pw_hash, pw_salt = hash_password(payload.password)
    bundle = generate_user_key_bundle(payload.password)
    now = utc_now_iso()

    user_model = User(
        username=clean_username,
        display_name=payload.display_name,
        role="member",
        department=payload.department,
        bio=payload.bio,
        password_hash=pw_hash,
        password_salt=pw_salt,
        public_key_b64=bundle.public_key_b64,
        encrypted_private_key_b64=bundle.encrypted_private_key_b64,
        key_nonce_b64=bundle.key_nonce_b64,
        key_salt_b64=bundle.key_salt_b64,
    )

    try:
        with db_session() as conn:
            cursor = conn.execute(
                """
                INSERT INTO users (
                    username, display_name, role, department, bio,
                    password_hash, password_salt,
                    public_key_b64, encrypted_private_key_b64, key_nonce_b64, key_salt_b64,
                    is_active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    user_model.username,
                    user_model.display_name,
                    user_model.role,
                    user_model.department,
                    user_model.bio,
                    user_model.password_hash,
                    user_model.password_salt,
                    user_model.public_key_b64,
                    user_model.encrypted_private_key_b64,
                    user_model.key_nonce_b64,
                    user_model.key_salt_b64,
                    now,
                ),
            )
            user_id = int(cursor.lastrowid)
            record_audit(
                conn,
                actor_id=user_id,
                actor_username=user_model.username,
                action="auth.register",
                detail=f"Registered member in {user_model.department}",
            )
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Username '{clean_username}' is already taken.",
        ) from exc

    user_obj = row_to_user(row)
    token = create_access_token(user_id, user_obj.username, user_obj.role)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user_obj.to_public_dict(),
        "key_bundle": {
            "public_key_b64": user_obj.public_key_b64,
            "encrypted_private_key_b64": user_obj.encrypted_private_key_b64,
            "key_nonce_b64": user_obj.key_nonce_b64,
            "key_salt_b64": user_obj.key_salt_b64,
        },
    }


@app.post("/api/v1/auth/login")
def login_user(payload: LoginRequest) -> dict[str, Any]:
    init_db()
    username = payload.username.strip().lower()
    with db_session() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if not row or not verify_password(payload.password, row["password_hash"], row["password_salt"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )
        if not bool(row["is_active"]):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This account has been deactivated by an administrator.",
            )
        record_audit(
            conn,
            actor_id=row["id"],
            actor_username=row["username"],
            action="auth.login",
            detail="User signed in",
        )

    user_obj = row_to_user(row)
    token = create_access_token(int(user_obj.id or 0), user_obj.username, user_obj.role)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user_obj.to_public_dict(),
        "key_bundle": {
            "public_key_b64": user_obj.public_key_b64,
            "encrypted_private_key_b64": user_obj.encrypted_private_key_b64,
            "key_nonce_b64": user_obj.key_nonce_b64,
            "key_salt_b64": user_obj.key_salt_b64,
        },
    }


# ---------------------------------------------------------------------------
# User & Profile Endpoints
# ---------------------------------------------------------------------------


@app.get("/api/v1/users/me")
def get_my_profile(auth: AuthContext = Depends(get_current_auth)) -> dict[str, Any]:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (auth.user_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    data = row_to_user(row).to_public_dict()
    data["fingerprint"] = public_key_fingerprint(data["public_key_b64"])
    return data


@app.patch("/api/v1/users/me")
def update_my_profile(
    payload: ProfileUpdateRequest, auth: AuthContext = Depends(get_current_auth)
) -> dict[str, Any]:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (auth.user_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
        user = row_to_user(row)
        try:
            user.update_profile(
                display_name=payload.display_name,
                department=payload.department,
                bio=payload.bio,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        conn.execute(
            "UPDATE users SET display_name = ?, department = ?, bio = ? WHERE id = ?",
            (user.display_name, user.department, user.bio, auth.user_id),
        )
        record_audit(
            conn,
            actor_id=auth.user_id,
            actor_username=auth.username,
            action="user.profile_update",
            detail="Updated profile details",
        )
    data = user.to_public_dict()
    data["fingerprint"] = public_key_fingerprint(data["public_key_b64"])
    return data


@app.get("/api/v1/users")
def list_users(auth: AuthContext = Depends(get_current_auth)) -> list[dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY display_name ASC").fetchall()
    result: list[dict[str, Any]] = []
    for row in rows:
        item = row_to_user(row).to_public_dict()
        item["fingerprint"] = public_key_fingerprint(item["public_key_b64"])
        result.append(item)
    return result


@app.get("/api/v1/users/{user_id}")
def get_user_profile(user_id: int, auth: AuthContext = Depends(get_current_auth)) -> dict[str, Any]:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    data = row_to_user(row).to_public_dict()
    data["fingerprint"] = public_key_fingerprint(data["public_key_b64"])
    return data


@app.patch("/api/v1/users/{user_id}/role")
def update_user_role(
    user_id: int,
    payload: RoleUpdateRequest,
    auth: AuthContext = Depends(get_current_auth),
) -> dict[str, Any]:
    try:
        return _service_update_user_role(
            auth, target_user_id=user_id, role=payload.role, is_active=payload.is_active
        )
    except (AuthenticationError, AuthorizationError, ValueError) as exc:
        _handle_domain_errors(exc)
        raise


# ---------------------------------------------------------------------------
# Feed, Posts & Comments Endpoints
# ---------------------------------------------------------------------------


@app.get("/api/v1/posts")
def list_posts(
    limit: int = Query(default=settings.default_page_size, ge=1, le=50),
    cursor: int | None = Query(default=None, ge=1),
    tag: str | None = Query(default=None, max_length=32),
    search: str | None = Query(default=None, max_length=100),
    auth: AuthContext = Depends(get_current_auth),
) -> dict[str, Any]:
    try:
        return _service_get_feed(auth, limit=limit, cursor=cursor, tag=tag, search=search)
    except (AuthenticationError, AuthorizationError, ValueError) as exc:
        _handle_domain_errors(exc)
        raise


@app.post("/api/v1/posts", status_code=status.HTTP_201_CREATED)
def create_post(
    payload: CreatePostRequest, auth: AuthContext = Depends(get_current_auth)
) -> dict[str, Any]:
    try:
        return _service_create_post(
            auth,
            title=payload.title,
            content=payload.content,
            tags=payload.tags,
            visibility=payload.visibility,
        )
    except (AuthenticationError, AuthorizationError, ValueError) as exc:
        _handle_domain_errors(exc)
        raise


@app.post("/api/v1/posts/{post_id}/like")
def toggle_like(post_id: int, auth: AuthContext = Depends(get_current_auth)) -> dict[str, Any]:
    try:
        return _service_toggle_like(auth, post_id=post_id)
    except (AuthenticationError, AuthorizationError, ValueError) as exc:
        _handle_domain_errors(exc)
        raise


@app.delete("/api/v1/posts/{post_id}")
def delete_post(post_id: int, auth: AuthContext = Depends(get_current_auth)) -> dict[str, Any]:
    try:
        return _service_delete_post(auth, post_id=post_id)
    except (AuthenticationError, AuthorizationError, ValueError) as exc:
        _handle_domain_errors(exc)
        raise


@app.get("/api/v1/posts/{post_id}/comments")
def list_comments(post_id: int, auth: AuthContext = Depends(get_current_auth)) -> list[dict[str, Any]]:
    try:
        return _service_list_comments(auth, post_id=post_id)
    except (AuthenticationError, AuthorizationError, ValueError) as exc:
        _handle_domain_errors(exc)
        raise


@app.post("/api/v1/posts/{post_id}/comments", status_code=status.HTTP_201_CREATED)
def create_comment(
    post_id: int,
    payload: CreateCommentRequest,
    auth: AuthContext = Depends(get_current_auth),
) -> dict[str, Any]:
    try:
        return _service_create_comment(auth, post_id=post_id, content=payload.content)
    except (AuthenticationError, AuthorizationError, ValueError) as exc:
        _handle_domain_errors(exc)
        raise


# ---------------------------------------------------------------------------
# End-to-End Encrypted Direct Messages Endpoints
# ---------------------------------------------------------------------------


@app.post("/api/v1/messages", status_code=status.HTTP_201_CREATED)
def send_message(
    payload: CreateMessageRequest, auth: AuthContext = Depends(get_current_auth)
) -> dict[str, Any]:
    try:
        return _service_send_message(auth, payload)
    except (AuthenticationError, AuthorizationError, ValueError) as exc:
        _handle_domain_errors(exc)
        raise


@app.get("/api/v1/messages/conversations/{peer_id}")
def get_conversation(
    peer_id: int, auth: AuthContext = Depends(get_current_auth)
) -> list[dict[str, Any]]:
    try:
        return _service_get_conversation(auth, peer_id=peer_id)
    except (AuthenticationError, AuthorizationError, ValueError) as exc:
        _handle_domain_errors(exc)
        raise


@app.get("/api/v1/messages/unread-summary")
def unread_summary(auth: AuthContext = Depends(get_current_auth)) -> dict[str, Any]:
    with db_session() as conn:
        total = conn.execute(
            "SELECT COUNT(*) AS cnt FROM messages WHERE recipient_id = ? AND is_read = 0",
            (auth.user_id,),
        ).fetchone()["cnt"]
        by_sender_rows = conn.execute(
            """
            SELECT sender_id, COUNT(*) AS cnt
            FROM messages
            WHERE recipient_id = ? AND is_read = 0
            GROUP BY sender_id
            """,
            (auth.user_id,),
        ).fetchall()
    return {
        "total_unread": total,
        "by_sender": {str(r["sender_id"]): r["cnt"] for r in by_sender_rows},
    }


# ---------------------------------------------------------------------------
# External Integrations & Admin Endpoints
# ---------------------------------------------------------------------------


@app.get("/api/v1/integrations/health")
def integration_health() -> dict[str, Any]:
    init_db()
    with db_session() as conn:
        user_count = conn.execute("SELECT COUNT(*) AS cnt FROM users WHERE is_active = 1").fetchone()["cnt"]
        post_count = conn.execute("SELECT COUNT(*) AS cnt FROM posts").fetchone()["cnt"]
    return {
        "status": "ok",
        "service": settings.app_name,
        "lan_ip": get_lan_ip(),
        "active_users": user_count,
        "total_posts": post_count,
        "encryption": "X25519+HKDF-SHA256+AES-256-GCM",
    }


@app.get("/api/v1/integrations/keys")
def list_integration_keys(auth: AuthContext = Depends(get_current_auth)) -> list[dict[str, Any]]:
    try:
        return _service_list_integration_keys(auth)
    except (AuthenticationError, AuthorizationError) as exc:
        _handle_domain_errors(exc)
        raise


@app.post("/api/v1/integrations/keys", status_code=status.HTTP_201_CREATED)
def create_integration_key(
    payload: CreateIntegrationKeyRequest,
    auth: AuthContext = Depends(get_current_auth),
) -> dict[str, Any]:
    try:
        return _service_create_integration_key(auth, label=payload.label)
    except (AuthenticationError, AuthorizationError, ValueError) as exc:
        _handle_domain_errors(exc)
        raise


@app.get("/api/v1/integrations/audit-logs")
def list_audit_logs(
    limit: int = Query(default=30, ge=1, le=100),
    auth: AuthContext = Depends(get_current_auth),
) -> list[dict[str, Any]]:
    try:
        return _service_list_audit_logs(auth, limit=limit)
    except (AuthenticationError, AuthorizationError) as exc:
        _handle_domain_errors(exc)
        raise


@app.post("/api/v1/integrations/webhooks/ingest", status_code=status.HTTP_201_CREATED)
def ingest_webhook_post(
    payload: WebhookIngestRequest,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> dict[str, Any]:
    """Allow external LAN tools (CI, monitoring, bots) to publish posts via API key."""
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header.",
        )
    key_hash = hash_api_key(x_api_key.strip())
    with db_session() as conn:
        key_row = conn.execute(
            """
            SELECT k.id, k.label, k.created_by, u.username, u.role, u.department
            FROM integration_keys k
            JOIN users u ON u.id = k.created_by
            WHERE k.key_hash = ? AND k.is_active = 1 AND u.is_active = 1
            """,
            (key_hash,),
        ).fetchone()
        if not key_row:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or inactive integration API key.",
            )
        ctx = AuthContext(
            user_id=key_row["created_by"],
            username=key_row["username"],
            role=key_row["role"],
            department=key_row["department"],
        )
        record_audit(
            conn,
            actor_id=ctx.user_id,
            actor_username=ctx.username,
            action="integration.webhook_ingest",
            detail=f"Source={payload.source}, Key={key_row['label']}",
        )

    return _service_create_post(
        ctx,
        title=payload.title,
        content=payload.content,
        tags=payload.tags,
        visibility="all",
        source=payload.source,
    )
