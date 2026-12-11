"""Generator-based lazy feed and log loaders for memory-efficient pagination."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

from app.database import db_session, row_to_post
from app.models import Post


def stream_feed_batches(
    *,
    viewer_id: int,
    viewer_department: str = "General",
    batch_size: int = 10,
    start_cursor: int | None = None,
    tag: str | None = None,
    search: str | None = None,
    db_path: Path | None = None,
) -> Iterator[tuple[list[Post], int | None]]:
    """Yield `(posts_batch, next_cursor)` lazily using SQLite keyset pagination.

    Keyset (`id < cursor`) avoids OFFSET scans and keeps memory usage O(batch_size)
    regardless of total post count.
    """
    if batch_size <= 0:
        raise ValueError("batch_size must be positive.")

    cursor = start_cursor
    normalized_tag = tag.strip().lower().lstrip("#") if tag else None
    normalized_search = search.strip().lower() if search else None

    while True:
        conditions = [
            "(p.visibility = 'all' OR u.department = ? OR p.author_id = ?)"
        ]
        params: list[object] = [viewer_department, viewer_id]

        if cursor is not None:
            conditions.append("p.id < ?")
            params.append(cursor)

        if normalized_tag:
            conditions.append("LOWER(p.tags_json) LIKE ?")
            params.append(f'%"{normalized_tag}"%')

        if normalized_search:
            conditions.append(
                "(LOWER(p.title) LIKE ? OR LOWER(p.content) LIKE ? OR LOWER(u.username) LIKE ?)"
            )
            like_expr = f"%{normalized_search}%"
            params.extend([like_expr, like_expr, like_expr])

        where_clause = " AND ".join(conditions)
        query = f"""
            SELECT
                p.id, p.author_id, u.username AS author_username,
                u.display_name AS author_display_name,
                u.department AS author_department,
                p.title, p.content, p.tags_json, p.visibility, p.source, p.created_at,
                (SELECT COUNT(*) FROM post_likes pl WHERE pl.post_id = p.id) AS likes_count,
                (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comments_count,
                EXISTS(
                    SELECT 1 FROM post_likes pl2
                    WHERE pl2.post_id = p.id AND pl2.user_id = ?
                ) AS liked_by_me
            FROM posts p
            JOIN users u ON u.id = p.author_id
            WHERE {where_clause}
            ORDER BY p.id DESC
            LIMIT ?
        """

        with db_session(db_path) as conn:
            rows = conn.execute(query, [viewer_id, *params, batch_size + 1]).fetchall()

        if not rows:
            return

        has_more = len(rows) > batch_size
        page_rows = rows[:batch_size]
        posts = [row_to_post(row) for row in page_rows]
        next_cursor = posts[-1].id if has_more else None
        yield posts, next_cursor

        if not has_more:
            return
        cursor = next_cursor


def stream_post_feed(
    *,
    viewer_id: int,
    viewer_department: str = "General",
    batch_size: int = 10,
    start_cursor: int | None = None,
    tag: str | None = None,
    search: str | None = None,
    db_path: Path | None = None,
) -> Iterator[Post]:
    """Yield individual Post objects lazily one by one from batched database queries."""
    for batch, _ in stream_feed_batches(
        viewer_id=viewer_id,
        viewer_department=viewer_department,
        batch_size=batch_size,
        start_cursor=start_cursor,
        tag=tag,
        search=search,
        db_path=db_path,
    ):
        yield from batch
