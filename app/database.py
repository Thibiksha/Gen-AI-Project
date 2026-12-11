"""SQLite database initialization and repository helpers for IntraSocial."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from app.config import settings
from app.models import Comment, Message, Post, User, utc_now_iso
from app.security import generate_user_key_bundle, hash_password


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    """Open a configured SQLite connection with WAL mode and foreign keys enabled."""
    target = Path(db_path or settings.db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


@contextmanager
def db_session(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    """Context manager yielding a committed/rolled-back SQLite connection."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> None:
    """Create database tables, indexes, and default admin/webhook seed if empty."""
    with db_session(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'member')),
                department TEXT NOT NULL DEFAULT 'General',
                bio TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                public_key_b64 TEXT NOT NULL,
                encrypted_private_key_b64 TEXT NOT NULL,
                key_nonce_b64 TEXT NOT NULL,
                key_salt_b64 TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                author_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                tags_json TEXT NOT NULL DEFAULT '[]',
                visibility TEXT NOT NULL DEFAULT 'all' CHECK(visibility IN ('all', 'department')),
                source TEXT NOT NULL DEFAULT 'web',
                created_at TEXT NOT NULL,
                FOREIGN KEY(author_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_posts_id_desc ON posts(id DESC);

            CREATE TABLE IF NOT EXISTS post_likes (
                post_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY(post_id, user_id),
                FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                post_id INTEGER NOT NULL,
                author_id INTEGER NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(post_id) REFERENCES posts(id) ON DELETE CASCADE,
                FOREIGN KEY(author_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_comments_post_id ON comments(post_id, id ASC);

            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                recipient_id INTEGER NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                sender_public_key_b64 TEXT NOT NULL,
                recipient_public_key_b64 TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY(recipient_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_messages_pair
                ON messages(sender_id, recipient_id, id ASC);

            CREATE TABLE IF NOT EXISTS integration_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                label TEXT NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                created_by INTEGER NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id INTEGER,
                actor_username TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            """
        )

        # Ensure an initial admin account exists for first-run LAN setup.
        existing = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
        if existing == 0:
            pw_hash, pw_salt = hash_password("Admin@1234")
            bundle = generate_user_key_bundle("Admin@1234")
            now = utc_now_iso()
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
                    "admin",
                    "Platform Administrator",
                    "admin",
                    "IT Security",
                    "Default IntraSocial administrator account. Rotate password after first login.",
                    pw_hash,
                    pw_salt,
                    bundle.public_key_b64,
                    bundle.encrypted_private_key_b64,
                    bundle.key_nonce_b64,
                    bundle.key_salt_b64,
                    now,
                ),
            )
            admin_id = cursor.lastrowid
            conn.execute(
                """
                INSERT INTO posts (author_id, title, content, tags_json, visibility, source, created_at)
                VALUES (?, ?, ?, ?, 'all', 'system', ?)
                """,
                (
                    admin_id,
                    "Welcome to IntraSocial LAN Network",
                    (
                        "IntraSocial is live on your local area network. "
                        "Use the feed for team announcements, collaborate via threaded comments, "
                        "and exchange end-to-end encrypted direct messages using X25519 + AES-256-GCM."
                    ),
                    json.dumps(["announcement", "security", "onboarding"]),
                    now,
                ),
            )


def row_to_user(row: sqlite3.Row) -> User:
    """Map a SQLite row to a User domain object."""
    return User(
        id=row["id"],
        username=row["username"],
        display_name=row["display_name"],
        role=row["role"],
        department=row["department"],
        bio=row["bio"],
        password_hash=row["password_hash"],
        password_salt=row["password_salt"],
        public_key_b64=row["public_key_b64"],
        encrypted_private_key_b64=row["encrypted_private_key_b64"],
        key_nonce_b64=row["key_nonce_b64"],
        key_salt_b64=row["key_salt_b64"],
        is_active=bool(row["is_active"]),
        created_at=row["created_at"],
    )


def row_to_post(row: sqlite3.Row) -> Post:
    """Map a joined SQLite row to a Post domain object."""
    return Post(
        id=row["id"],
        author_id=row["author_id"],
        author_username=row["author_username"],
        author_display_name=row["author_display_name"],
        author_department=row["author_department"],
        title=row["title"],
        content=row["content"],
        tags=json.loads(row["tags_json"] or "[]"),
        visibility=row["visibility"],
        source=row["source"],
        likes_count=row["likes_count"],
        comments_count=row["comments_count"],
        liked_by_me=bool(row["liked_by_me"]),
        created_at=row["created_at"],
    )


def row_to_comment(row: sqlite3.Row) -> Comment:
    """Map a joined SQLite row to a Comment domain object."""
    return Comment(
        id=row["id"],
        post_id=row["post_id"],
        author_id=row["author_id"],
        author_username=row["author_username"],
        author_display_name=row["author_display_name"],
        content=row["content"],
        created_at=row["created_at"],
    )


def row_to_message(row: sqlite3.Row) -> Message:
    """Map a joined SQLite row to a Message domain object."""
    return Message(
        id=row["id"],
        sender_id=row["sender_id"],
        recipient_id=row["recipient_id"],
        sender_username=row["sender_username"],
        recipient_username=row["recipient_username"],
        ciphertext_b64=row["ciphertext_b64"],
        nonce_b64=row["nonce_b64"],
        sender_public_key_b64=row["sender_public_key_b64"],
        recipient_public_key_b64=row["recipient_public_key_b64"],
        is_read=bool(row["is_read"]),
        created_at=row["created_at"],
    )


def record_audit(
    conn: sqlite3.Connection,
    *,
    actor_id: int | None,
    actor_username: str,
    action: str,
    detail: str = "",
) -> None:
    """Write an audit log entry using an active database connection."""
    conn.execute(
        """
        INSERT INTO audit_logs (actor_id, actor_username, action, detail, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (actor_id, actor_username, action, detail[:500], utc_now_iso()),
    )
