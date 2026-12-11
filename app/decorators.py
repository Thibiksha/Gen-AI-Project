"""Authentication, role-based access control, and audit logging decorators."""

from __future__ import annotations

import functools
import inspect
from dataclasses import dataclass
from typing import Any, Callable, TypeVar

from jwt import InvalidTokenError

from app.database import db_session, record_audit
from app.security import decode_access_token


F = TypeVar("F", bound=Callable[..., Any])


class AuthenticationError(PermissionError):
    """Raised when an unauthenticated or invalid session attempts a protected call."""


class AuthorizationError(PermissionError):
    """Raised when an authenticated user lacks the required role or ownership."""


@dataclass(frozen=True)
class AuthContext:
    """Authenticated caller context verified from a JWT or service session."""

    user_id: int
    username: str
    role: str
    department: str = "General"
    is_active: bool = True

    @classmethod
    def from_token(cls, token: str) -> AuthContext:
        """Validate a JWT bearer token and construct an AuthContext."""
        if not token:
            raise AuthenticationError("Missing authentication token.")
        try:
            payload = decode_access_token(token)
            user_id = int(payload["sub"])
            username = str(payload["username"])
            role = str(payload["role"])
        except (InvalidTokenError, KeyError, ValueError) as exc:
            raise AuthenticationError("Invalid or expired authentication token.") from exc

        with db_session() as conn:
            row = conn.execute(
                "SELECT id, username, role, department, is_active FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            if not row or not bool(row["is_active"]):
                raise AuthenticationError("User account is inactive or no longer exists.")
            return cls(
                user_id=row["id"],
                username=row["username"],
                role=row["role"],
                department=row["department"],
                is_active=True,
            )


def _extract_auth_context(args: tuple[Any, ...], kwargs: dict[str, Any]) -> AuthContext | None:
    if "auth" in kwargs and isinstance(kwargs["auth"], AuthContext):
        return kwargs["auth"]
    if "token" in kwargs and isinstance(kwargs["token"], str):
        return AuthContext.from_token(kwargs["token"])
    for arg in args:
        if isinstance(arg, AuthContext):
            return arg
    return None


def require_auth(func: F) -> F:
    """Decorator enforcing a valid, active AuthContext on sync or async functions."""

    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            ctx = _extract_auth_context(args, kwargs)
            if ctx is None or not ctx.is_active:
                raise AuthenticationError("Authentication required.")
            return await func(*args, **kwargs)

        return async_wrapper  # type: ignore[return-value]

    @functools.wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        ctx = _extract_auth_context(args, kwargs)
        if ctx is None or not ctx.is_active:
            raise AuthenticationError("Authentication required.")
        return func(*args, **kwargs)

    return sync_wrapper  # type: ignore[return-value]


def require_role(*allowed_roles: str) -> Callable[[F], F]:
    """Decorator enforcing role-based access control (RBAC) for protected operations."""
    allowed = frozenset(allowed_roles)

    def decorator(func: F) -> F:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                ctx = _extract_auth_context(args, kwargs)
                if ctx is None or not ctx.is_active:
                    raise AuthenticationError("Authentication required.")
                if ctx.role not in allowed:
                    raise AuthorizationError(
                        f"Access denied for role '{ctx.role}'. Required: {sorted(allowed)}."
                    )
                return await func(*args, **kwargs)

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            ctx = _extract_auth_context(args, kwargs)
            if ctx is None or not ctx.is_active:
                raise AuthenticationError("Authentication required.")
            if ctx.role not in allowed:
                raise AuthorizationError(
                    f"Access denied for role '{ctx.role}'. Required: {sorted(allowed)}."
                )
            return func(*args, **kwargs)

        return sync_wrapper  # type: ignore[return-value]

    return decorator


def audit_action(action_name: str) -> Callable[[F], F]:
    """Decorator recording audited operations in the database audit log."""

    def decorator(func: F) -> F:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                result = await func(*args, **kwargs)
                ctx = _extract_auth_context(args, kwargs)
                with db_session() as conn:
                    record_audit(
                        conn,
                        actor_id=ctx.user_id if ctx else None,
                        actor_username=ctx.username if ctx else "system",
                        action=action_name,
                        detail=f"Completed {func.__name__}",
                    )
                return result

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            result = func(*args, **kwargs)
            ctx = _extract_auth_context(args, kwargs)
            with db_session() as conn:
                record_audit(
                    conn,
                    actor_id=ctx.user_id if ctx else None,
                    actor_username=ctx.username if ctx else "system",
                    action=action_name,
                    detail=f"Completed {func.__name__}",
                )
            return result

        return sync_wrapper  # type: ignore[return-value]

    return decorator
