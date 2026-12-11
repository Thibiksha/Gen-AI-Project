"""Async I/O REST client using httpx and asyncio.gather for concurrent data fetching."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from app.config import settings


class IntraSocialAsyncClient:
    """Non-blocking client for fetching IntraSocial API resources concurrently."""

    def __init__(self, base_url: str | None = None, timeout: float = 10.0) -> None:
        self.base_url = (base_url or settings.api_base_url).rstrip("/")
        self.timeout = timeout

    @staticmethod
    def _headers(token: str | None = None) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    async def login(self, username: str, password: str) -> dict[str, Any]:
        async with httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout) as client:
            resp = await client.post(
                "/api/v1/auth/login",
                json={"username": username, "password": password},
            )
            resp.raise_for_status()
            return resp.json()

    async def register(
        self,
        username: str,
        display_name: str,
        password: str,
        department: str,
        bio: str = "",
    ) -> dict[str, Any]:
        async with httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout) as client:
            resp = await client.post(
                "/api/v1/auth/register",
                json={
                    "username": username,
                    "display_name": display_name,
                    "password": password,
                    "department": department,
                    "bio": bio,
                },
            )
            resp.raise_for_status()
            return resp.json()

    async def fetch_dashboard_bundle(
        self,
        token: str,
        *,
        limit: int = 8,
        cursor: int | None = None,
        tag: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        """Concurrently fetch feed, directory, profile, unread summary, and API health."""
        feed_params: dict[str, Any] = {"limit": limit}
        if cursor is not None:
            feed_params["cursor"] = cursor
        if tag:
            feed_params["tag"] = tag
        if search:
            feed_params["search"] = search

        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            feed_req = client.get("/api/v1/posts", params=feed_params)
            users_req = client.get("/api/v1/users")
            me_req = client.get("/api/v1/users/me")
            unread_req = client.get("/api/v1/messages/unread-summary")
            health_req = client.get("/api/v1/integrations/health")

            feed_res, users_res, me_res, unread_res, health_res = await asyncio.gather(
                feed_req,
                users_req,
                me_req,
                unread_req,
                health_req,
            )

            for response in (feed_res, users_res, me_res, unread_res, health_res):
                response.raise_for_status()

            return {
                "feed": feed_res.json(),
                "users": users_res.json(),
                "me": me_res.json(),
                "unread": unread_res.json(),
                "health": health_res.json(),
            }

    async def fetch_posts_page(
        self,
        token: str,
        *,
        limit: int = 8,
        cursor: int | None = None,
        tag: str | None = None,
        search: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit}
        if cursor is not None:
            params["cursor"] = cursor
        if tag:
            params["tag"] = tag
        if search:
            params["search"] = search
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            resp = await client.get("/api/v1/posts", params=params)
            resp.raise_for_status()
            return resp.json()

    async def create_post(
        self,
        token: str,
        *,
        title: str,
        content: str,
        tags: list[str],
        visibility: str = "all",
    ) -> dict[str, Any]:
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            resp = await client.post(
                "/api/v1/posts",
                json={
                    "title": title,
                    "content": content,
                    "tags": tags,
                    "visibility": visibility,
                },
            )
            resp.raise_for_status()
            return resp.json()

    async def toggle_like(self, token: str, post_id: int) -> dict[str, Any]:
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            resp = await client.post(f"/api/v1/posts/{post_id}/like")
            resp.raise_for_status()
            return resp.json()

    async def delete_post(self, token: str, post_id: int) -> dict[str, Any]:
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            resp = await client.delete(f"/api/v1/posts/{post_id}")
            resp.raise_for_status()
            return resp.json()

    async def fetch_comments(self, token: str, post_id: int) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            resp = await client.get(f"/api/v1/posts/{post_id}/comments")
            resp.raise_for_status()
            return resp.json()

    async def add_comment(self, token: str, post_id: int, content: str) -> dict[str, Any]:
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            resp = await client.post(
                f"/api/v1/posts/{post_id}/comments",
                json={"content": content},
            )
            resp.raise_for_status()
            return resp.json()

    async def fetch_conversation_and_peer(
        self, token: str, peer_id: int
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Concurrently fetch encrypted message thread and peer public profile."""
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            msgs_res, peer_res = await asyncio.gather(
                client.get(f"/api/v1/messages/conversations/{peer_id}"),
                client.get(f"/api/v1/users/{peer_id}"),
            )
            msgs_res.raise_for_status()
            peer_res.raise_for_status()
            return msgs_res.json(), peer_res.json()

    async def send_encrypted_message(
        self,
        token: str,
        *,
        recipient_id: int,
        ciphertext_b64: str,
        nonce_b64: str,
        sender_public_key_b64: str,
    ) -> dict[str, Any]:
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            resp = await client.post(
                "/api/v1/messages",
                json={
                    "recipient_id": recipient_id,
                    "ciphertext_b64": ciphertext_b64,
                    "nonce_b64": nonce_b64,
                    "sender_public_key_b64": sender_public_key_b64,
                },
            )
            resp.raise_for_status()
            return resp.json()

    async def update_profile(
        self,
        token: str,
        *,
        display_name: str,
        department: str,
        bio: str,
    ) -> dict[str, Any]:
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            resp = await client.patch(
                "/api/v1/users/me",
                json={
                    "display_name": display_name,
                    "department": department,
                    "bio": bio,
                },
            )
            resp.raise_for_status()
            return resp.json()

    async def update_user_role(
        self,
        token: str,
        *,
        user_id: int,
        role: str,
        is_active: bool,
    ) -> dict[str, Any]:
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            resp = await client.patch(
                f"/api/v1/users/{user_id}/role",
                json={"role": role, "is_active": is_active},
            )
            resp.raise_for_status()
            return resp.json()

    async def fetch_admin_overview(self, token: str) -> dict[str, Any]:
        """Concurrently fetch integration API keys and recent security audit logs."""
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            keys_res, audit_res = await asyncio.gather(
                client.get("/api/v1/integrations/keys"),
                client.get("/api/v1/integrations/audit-logs"),
            )
            keys_res.raise_for_status()
            audit_res.raise_for_status()
            return {
                "keys": keys_res.json(),
                "audit_logs": audit_res.json(),
            }

    async def create_integration_key(self, token: str, label: str) -> dict[str, Any]:
        async with httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(token),
            timeout=self.timeout,
        ) as client:
            resp = await client.post(
                "/api/v1/integrations/keys",
                json={"label": label},
            )
            resp.raise_for_status()
            return resp.json()

    async def ingest_external_webhook(
        self,
        api_key: str,
        *,
        title: str,
        content: str,
        tags: list[str],
        source: str,
    ) -> dict[str, Any]:
        async with httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout) as client:
            resp = await client.post(
                "/api/v1/integrations/webhooks/ingest",
                headers={"X-API-Key": api_key},
                json={
                    "title": title,
                    "content": content,
                    "tags": tags,
                    "source": source,
                },
            )
            resp.raise_for_status()
            return resp.json()


def run_async(coro: Any) -> Any:
    """Safely execute an async coroutine from synchronous Streamlit callbacks."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    # Fallback when called inside an active event loop.
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()
