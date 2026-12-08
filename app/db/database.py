"""SQLite persistence layer for IntraSocial."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

from app.models.domain import Comment, Message, Post, User, utc_now_iso


class DatabaseManager:
    """Thread-safe SQLite manager with parameterized queries and domain mapping."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.init_schema()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a configured SQLite connection with row factory and transaction handling."""
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        """Create tables and indexes if they do not exist."""
        with self._lock, self.connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'member',
                    department TEXT NOT NULL DEFAULT 'General',
                    bio TEXT NOT NULL DEFAULT '',
                    password_hash TEXT NOT NULL,
                    public_key_b64 TEXT NOT NULL,
                    encrypted_private_key_b64 TEXT NOT NULL,
                    key_salt_b64 TEXT NOT NULL,
                    key_nonce_b64 TEXT NOT NULL,
                    key_fingerprint TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS posts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    author_username TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'General',
                    likes_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (author_username) REFERENCES users(username) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS post_likes (
                    post_id INTEGER NOT NULL,
                    username TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (post_id, username),
                    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
                    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS comments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    post_id INTEGER NOT NULL,
                    author_username TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
                    FOREIGN KEY (author_username) REFERENCES users(username) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender_username TEXT NOT NULL,
                    recipient_username TEXT NOT NULL,
                    ciphertext_b64 TEXT NOT NULL,
                    nonce_b64 TEXT NOT NULL,
                    sender_public_key_b64 TEXT NOT NULL,
                    aad TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    read_at TEXT,
                    FOREIGN KEY (sender_username) REFERENCES users(username) ON DELETE CASCADE,
                    FOREIGN KEY (recipient_username) REFERENCES users(username) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS webhooks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor_username TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_posts_created ON posts(created_at DESC, id DESC);
                CREATE INDEX IF NOT EXISTS idx_posts_category ON posts(category);
                CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id, id ASC);
                CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender_username, recipient_username, id ASC);
                """
            )

    def count_users(self) -> int:
        with self.connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"])

    def create_user(self, user: User) -> User:
        with self._lock, self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO users (
                    username, display_name, role, department, bio,
                    password_hash, public_key_b64, encrypted_private_key_b64,
                    key_salt_b64, key_nonce_b64, key_fingerprint, is_active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user.username,
                    user.display_name,
                    user.role,
                    user.department,
                    user.bio,
                    user.password_hash,
                    user.public_key_b64,
                    user.encrypted_private_key_b64,
                    user.key_salt_b64,
                    user.key_nonce_b64,
                    user.key_fingerprint,
                    1 if user.is_active else 0,
                    user.created_at,
                ),
            )
            user.id = int(cur.lastrowid)
            return user

    def get_user_by_username(self, username: str) -> Optional[User]:
        target = username.strip().lower()
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (target,)).fetchone()
            return User.from_row(row) if row else None

    def list_users(self, search: Optional[str] = None) -> list[User]:
        with self.connection() as conn:
            if search:
                pattern = f"%{search.strip().lower()}%"
                rows = conn.execute(
                    """
                    SELECT * FROM users
                    WHERE is_active = 1
                      AND (LOWER(username) LIKE ? OR LOWER(display_name) LIKE ? OR LOWER(department) LIKE ?)
                    ORDER BY display_name ASC
                    """,
                    (pattern, pattern, pattern),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM users WHERE is_active = 1 ORDER BY display_name ASC"
                ).fetchall()
            return [User.from_row(r) for r in rows]

    def update_user_profile(
        self,
        username: str,
        display_name: Optional[str] = None,
        department: Optional[str] = None,
        bio: Optional[str] = None,
    ) -> Optional[User]:
        user = self.get_user_by_username(username)
        if not user:
            return None
        new_display = display_name.strip() if display_name is not None else user.display_name
        new_dept = department.strip() if department is not None else user.department
        new_bio = bio.strip() if bio is not None else user.bio
        with self._lock, self.connection() as conn:
            conn.execute(
                """
                UPDATE users
                SET display_name = ?, department = ?, bio = ?
                WHERE username = ?
                """,
                (new_display or user.username, new_dept or "General", new_bio, user.username),
            )
        return self.get_user_by_username(user.username)

    def update_user_role(self, username: str, role: str) -> Optional[User]:
        target = username.strip().lower()
        with self._lock, self.connection() as conn:
            conn.execute("UPDATE users SET role = ? WHERE username = ?", (role, target))
        return self.get_user_by_username(target)

    def create_post(self, post: Post) -> Post:
        with self._lock, self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO posts (
                    author_username, title, content, category, likes_count, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    post.author_username,
                    post.title,
                    post.content,
                    post.category,
                    post.likes_count,
                    post.created_at,
                    post.updated_at,
                ),
            )
            post.id = int(cur.lastrowid)
        created = self.get_post(post.id, viewer_username=post.author_username)
        assert created is not None
        return created

    def get_post(self, post_id: int, viewer_username: Optional[str] = None) -> Optional[Post]:
        with self.connection() as conn:
            row = conn.execute(
                """
                SELECT p.*,
                       u.display_name AS author_display_name,
                       u.department AS author_department,
                       (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count
                FROM posts p
                JOIN users u ON u.username = p.author_username
                WHERE p.id = ?
                """,
                (post_id,),
            ).fetchone()
            if not row:
                return None
            liked = False
            if viewer_username:
                like_row = conn.execute(
                    "SELECT 1 FROM post_likes WHERE post_id = ? AND username = ?",
                    (post_id, viewer_username.strip().lower()),
                ).fetchone()
                liked = like_row is not None
            return Post.from_row(row, liked_by_me=liked)

    def fetch_posts_slice(
        self,
        viewer_username: str,
        limit: int,
        offset: int,
        category: Optional[str] = None,
        search_query: Optional[str] = None,
    ) -> list[Post]:
        clauses: list[str] = []
        params: list[Any] = []
        if category and category != "All":
            clauses.append("p.category = ?")
            params.append(category)
        if search_query and search_query.strip():
            q = f"%{search_query.strip().lower()}%"
            clauses.append("(LOWER(p.title) LIKE ? OR LOWER(p.content) LIKE ? OR LOWER(p.author_username) LIKE ?)")
            params.extend([q, q, q])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT p.*,
                   u.display_name AS author_display_name,
                   u.department AS author_department,
                   (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count
            FROM posts p
            JOIN users u ON u.username = p.author_username
            {where_sql}
            ORDER BY p.id DESC
            LIMIT ? OFFSET ?
        """
        params.extend([limit, offset])

        with self.connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            if not rows:
                return []
            post_ids = [int(r["id"]) for r in rows]
            placeholders = ",".join("?" for _ in post_ids)
            liked_rows = conn.execute(
                f"SELECT post_id FROM post_likes WHERE username = ? AND post_id IN ({placeholders})",
                (viewer_username.strip().lower(), *post_ids),
            ).fetchall()
            liked_ids = {int(r["post_id"]) for r in liked_rows}
            return [Post.from_row(r, liked_by_me=(int(r["id"]) in liked_ids)) for r in rows]

    def toggle_post_like(self, post_id: int, username: str) -> Optional[Post]:
        target = username.strip().lower()
        with self._lock, self.connection() as conn:
            exists = conn.execute("SELECT 1 FROM posts WHERE id = ?", (post_id,)).fetchone()
            if not exists:
                return None
            liked = conn.execute(
                "SELECT 1 FROM post_likes WHERE post_id = ? AND username = ?",
                (post_id, target),
            ).fetchone()
            if liked:
                conn.execute(
                    "DELETE FROM post_likes WHERE post_id = ? AND username = ?",
                    (post_id, target),
                )
            else:
                conn.execute(
                    "INSERT INTO post_likes (post_id, username, created_at) VALUES (?, ?, ?)",
                    (post_id, target, utc_now_iso()),
                )
            conn.execute(
                "UPDATE posts SET likes_count = (SELECT COUNT(*) FROM post_likes WHERE post_id = ?) WHERE id = ?",
                (post_id, post_id),
            )
        return self.get_post(post_id, viewer_username=target)

    def delete_post(self, post_id: int) -> bool:
        with self._lock, self.connection() as conn:
            cur = conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
            return cur.rowcount > 0

    def create_comment(self, comment: Comment) -> Comment:
        with self._lock, self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO comments (post_id, author_username, content, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (comment.post_id, comment.author_username, comment.content, comment.created_at),
            )
            comment.id = int(cur.lastrowid)
            row = conn.execute(
                """
                SELECT c.*, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.username = c.author_username
                WHERE c.id = ?
                """,
                (comment.id,),
            ).fetchone()
            assert row is not None
            return Comment.from_row(row)

    def list_comments(self, post_id: int) -> list[Comment]:
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT c.*, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.username = c.author_username
                WHERE c.post_id = ?
                ORDER BY c.id ASC
                """,
                (post_id,),
            ).fetchall()
            return [Comment.from_row(r) for r in rows]

    def get_comment(self, comment_id: int) -> Optional[Comment]:
        with self.connection() as conn:
            row = conn.execute(
                """
                SELECT c.*, u.display_name AS author_display_name
                FROM comments c
                JOIN users u ON u.username = c.author_username
                WHERE c.id = ?
                """,
                (comment_id,),
            ).fetchone()
            return Comment.from_row(row) if row else None

    def delete_comment(self, comment_id: int) -> bool:
        with self._lock, self.connection() as conn:
            cur = conn.execute("DELETE FROM comments WHERE id = ?", (comment_id,))
            return cur.rowcount > 0

    def save_encrypted_message(self, message: Message) -> Message:
        with self._lock, self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO messages (
                    sender_username, recipient_username, ciphertext_b64,
                    nonce_b64, sender_public_key_b64, aad, created_at, read_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message.sender_username,
                    message.recipient_username,
                    message.ciphertext_b64,
                    message.nonce_b64,
                    message.sender_public_key_b64,
                    message.aad,
                    message.created_at,
                    message.read_at,
                ),
            )
            message.id = int(cur.lastrowid)
            return message

    def fetch_conversation_slice(
        self,
        user_a: str,
        user_b: str,
        limit: int,
        offset: int,
    ) -> list[Message]:
        a = user_a.strip().lower()
        b = user_b.strip().lower()
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM messages
                WHERE (sender_username = ? AND recipient_username = ?)
                   OR (sender_username = ? AND recipient_username = ?)
                ORDER BY id ASC
                LIMIT ? OFFSET ?
                """,
                (a, b, b, a, limit, offset),
            ).fetchall()
            return [Message.from_row(r) for r in rows]

    def mark_conversation_read(self, reader_username: str, peer_username: str) -> int:
        reader = reader_username.strip().lower()
        peer = peer_username.strip().lower()
        with self._lock, self.connection() as conn:
            cur = conn.execute(
                """
                UPDATE messages
                SET read_at = ?
                WHERE recipient_username = ? AND sender_username = ? AND read_at IS NULL
                """,
                (utc_now_iso(), reader, peer),
            )
            return cur.rowcount

    def get_unread_counts(self, username: str) -> dict[str, int]:
        target = username.strip().lower()
        with self.connection() as conn:
            rows = conn.execute(
                """
                SELECT sender_username, COUNT(*) AS cnt
                FROM messages
                WHERE recipient_username = ? AND read_at IS NULL
                GROUP BY sender_username
                """,
                (target,),
            ).fetchall()
            return {str(r["sender_username"]): int(r["cnt"]) for r in rows}

    def create_webhook(
        self,
        name: str,
        target_url: str,
        event_type: str,
        created_by: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._lock, self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO webhooks (name, target_url, event_type, created_by, is_active, created_at)
                VALUES (?, ?, ?, ?, 1, ?)
                """,
                (name.strip(), target_url.strip(), event_type.strip(), created_by, now),
            )
            row = conn.execute("SELECT * FROM webhooks WHERE id = ?", (cur.lastrowid,)).fetchone()
            assert row is not None
            return dict(row)

    def list_webhooks(self, event_type: Optional[str] = None) -> list[dict[str, Any]]:
        with self.connection() as conn:
            if event_type:
                rows = conn.execute(
                    "SELECT * FROM webhooks WHERE is_active = 1 AND event_type = ? ORDER BY id DESC",
                    (event_type,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM webhooks ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def delete_webhook(self, webhook_id: int) -> bool:
        with self._lock, self.connection() as conn:
            cur = conn.execute("DELETE FROM webhooks WHERE id = ?", (webhook_id,))
            return cur.rowcount > 0

    def record_audit_log(
        self,
        actor_username: str,
        action: str,
        detail: str,
        client_ip: str,
    ) -> None:
        with self._lock, self.connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (actor_username, action, detail, client_ip, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (actor_username, action, detail, client_ip, utc_now_iso()),
            )

    def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]
