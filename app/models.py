"""Object-oriented domain models for IntraSocial."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


VALID_ROLES = frozenset({"admin", "member"})
VALID_VISIBILITIES = frozenset({"all", "department"})


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class BaseEntity:
    """Base entity providing shared identity and serialization behavior."""

    id: int | None = None
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Serialize entity fields to a dictionary."""
        return asdict(self)


@dataclass
class User(BaseEntity):
    """Represents an authenticated internal platform user with E2EE key material."""

    username: str = ""
    display_name: str = ""
    role: str = "member"
    department: str = "General"
    bio: str = ""
    password_hash: str = ""
    password_salt: str = ""
    public_key_b64: str = ""
    encrypted_private_key_b64: str = ""
    key_nonce_b64: str = ""
    key_salt_b64: str = ""
    is_active: bool = True

    def __post_init__(self) -> None:
        self.username = self.username.strip().lower()
        self.display_name = (self.display_name or self.username).strip()
        self.department = (self.department or "General").strip()
        self.bio = self.bio.strip()
        if self.role not in VALID_ROLES:
            raise ValueError(f"Invalid role '{self.role}'. Must be one of {sorted(VALID_ROLES)}.")

    def update_profile(
        self,
        *,
        display_name: str | None = None,
        department: str | None = None,
        bio: str | None = None,
    ) -> None:
        """Update mutable user profile attributes with validation."""
        if display_name is not None:
            cleaned = display_name.strip()
            if not cleaned:
                raise ValueError("Display name cannot be empty.")
            self.display_name = cleaned
        if department is not None:
            cleaned_dept = department.strip()
            if not cleaned_dept:
                raise ValueError("Department cannot be empty.")
            self.department = cleaned_dept
        if bio is not None:
            self.bio = bio.strip()[:300]

    def to_public_dict(self) -> dict[str, Any]:
        """Return a safe representation excluding password hashes and private keys."""
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "role": self.role,
            "department": self.department,
            "bio": self.bio,
            "public_key_b64": self.public_key_b64,
            "is_active": self.is_active,
            "created_at": self.created_at,
        }


@dataclass
class Post(BaseEntity):
    """Represents a social feed post within the internal network."""

    author_id: int = 0
    author_username: str = ""
    author_display_name: str = ""
    author_department: str = "General"
    title: str = ""
    content: str = ""
    tags: list[str] = field(default_factory=list)
    visibility: str = "all"
    source: str = "web"
    likes_count: int = 0
    comments_count: int = 0
    liked_by_me: bool = False

    def __post_init__(self) -> None:
        self.title = self.title.strip()
        self.content = self.content.strip()
        self.visibility = (self.visibility or "all").strip().lower()
        if self.visibility not in VALID_VISIBILITIES:
            raise ValueError(
                f"Invalid visibility '{self.visibility}'. Must be one of {sorted(VALID_VISIBILITIES)}."
            )
        if not self.title:
            raise ValueError("Post title cannot be empty.")
        if not self.content:
            raise ValueError("Post content cannot be empty.")
        self.tags = self._normalize_tags(self.tags)

    @staticmethod
    def _normalize_tags(raw_tags: list[str]) -> list[str]:
        seen: set[str] = set()
        normalized: list[str] = []
        for tag in raw_tags:
            cleaned = tag.strip().lower().lstrip("#")
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                normalized.append(cleaned[:32])
        return normalized[:8]

    def summary(self, max_chars: int = 160) -> str:
        """Return a truncated preview of the post body."""
        if len(self.content) <= max_chars:
            return self.content
        return f"{self.content[: max_chars - 3].rstrip()}..."


@dataclass
class Comment(BaseEntity):
    """Represents a threaded comment attached to a Post."""

    post_id: int = 0
    author_id: int = 0
    author_username: str = ""
    author_display_name: str = ""
    content: str = ""

    def __post_init__(self) -> None:
        self.content = self.content.strip()
        if not self.content:
            raise ValueError("Comment content cannot be empty.")
        if self.post_id <= 0:
            raise ValueError("Comment must reference a valid post_id.")


@dataclass
class Message(BaseEntity):
    """Represents an end-to-end encrypted direct message between two users."""

    sender_id: int = 0
    recipient_id: int = 0
    sender_username: str = ""
    recipient_username: str = ""
    ciphertext_b64: str = ""
    nonce_b64: str = ""
    sender_public_key_b64: str = ""
    recipient_public_key_b64: str = ""
    is_read: bool = False

    def __post_init__(self) -> None:
        if self.sender_id <= 0 or self.recipient_id <= 0:
            raise ValueError("Message requires valid sender_id and recipient_id.")
        if self.sender_id == self.recipient_id:
            raise ValueError("Sender and recipient must be different users.")
        if not self.ciphertext_b64 or not self.nonce_b64:
            raise ValueError("Encrypted message requires ciphertext and nonce.")
