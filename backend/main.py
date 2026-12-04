from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, AsyncIterator, Iterator
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator

ROOT = Path(__file__).resolve().parents[1]
SEED_FILE = Path(__file__).with_name("seed_data.json")
ADMIN_FILE = Path(__file__).with_name("admin.html")
PORTFOLIO_FILE = ROOT / "Raghav Gupta – Portfolio.html"
COLLECTIONS = (
    "profile",
    "services",
    "skills",
    "projects",
    "education",
    "experience",
    "testimonials",
    "pricing",
    "blog",
)
REQUIRED_FIELDS: dict[str, set[str]] = {
    "profile": {"first_name", "last_name", "greeting", "roles", "intro", "socials", "stats"},
    "services": {"category", "title", "description", "icon", "link", "href"},
    "skills": {"name", "percent", "description"},
    "projects": {"category", "label", "title", "description", "href", "mark"},
    "education": {"title", "meta", "description"},
    "experience": {"title", "meta", "description"},
    "testimonials": {"quote", "name", "role"},
    "pricing": {"title", "amount", "cadence", "description", "features", "excluded", "popular"},
    "blog": {"title", "date", "description", "href"},
}
SLUG_PATTERN = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SESSION_COOKIE = "cms_session"
CSRF_COOKIE = "cms_csrf"
SESSION_HOURS = 12
LOGIN_WINDOW_SECONDS = 900
CONTACT_WINDOW_SECONDS = 900


@contextmanager
def database(path: Path) -> Iterator[sqlite3.Connection]:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, salt_hex, digest_hex = encoded.split("$", maxsplit=2)
        if algorithm != "scrypt":
            return False
        candidate = password_hash(password, bytes.fromhex(salt_hex)).split("$", maxsplit=2)[2]
        return hmac.compare_digest(candidate, digest_hex)
    except (ValueError, TypeError):
        return False


def safe_href(value: str) -> bool:
    if value.startswith("#"):
        return bool(re.fullmatch(r"#[a-zA-Z0-9_-]+", value))
    parsed = urlparse(value)
    return parsed.scheme in {"https", "http", "mailto"} and bool(parsed.netloc or parsed.path)


def validate_content(collection: str, data: dict[str, Any]) -> None:
    if collection not in REQUIRED_FIELDS:
        raise HTTPException(status_code=404, detail="Unknown content collection")
    missing = REQUIRED_FIELDS[collection] - data.keys()
    if missing:
        raise HTTPException(
            status_code=422,
            detail=f"Missing required content fields: {', '.join(sorted(missing))}",
        )
    serialized = json.dumps(data, ensure_ascii=False)
    if len(serialized) > 100_000:
        raise HTTPException(status_code=413, detail="Content item is too large")

    text_fields = REQUIRED_FIELDS[collection] - {"roles", "socials", "stats", "percent", "amount", "features", "excluded", "popular"}
    for key in text_fields:
        if not isinstance(data[key], str) or not data[key].strip():
            raise HTTPException(status_code=422, detail=f"{key} must be a non-empty string")

    if "href" in data and not safe_href(data["href"]):
        raise HTTPException(status_code=422, detail="Links must use http, https, mailto, or an in-page anchor")
    if collection == "profile":
        if not isinstance(data["roles"], list) or not data["roles"] or not all(
            isinstance(role, str) and role.strip() for role in data["roles"]
        ):
            raise HTTPException(status_code=422, detail="roles must be a non-empty list of strings")
        for field in ("socials", "stats"):
            if not isinstance(data[field], list):
                raise HTTPException(status_code=422, detail=f"{field} must be a list")
        if any(not isinstance(item, dict) for item in data["socials"] + data["stats"]):
            raise HTTPException(status_code=422, detail="socials and stats entries must be objects")
        for item in data["socials"]:
            if not isinstance(item.get("label"), str) or not safe_href(str(item.get("href", ""))):
                raise HTTPException(status_code=422, detail="Each social link needs a label and valid href")
        for item in data["stats"]:
            if not isinstance(item.get("label"), str) or not isinstance(item.get("value"), (str, int)):
                raise HTTPException(status_code=422, detail="Each stat needs a value and label")
    if collection == "skills":
        percent = data["percent"]
        if isinstance(percent, bool) or not isinstance(percent, int) or not 0 <= percent <= 100:
            raise HTTPException(status_code=422, detail="percent must be an integer between 0 and 100")
    if collection == "pricing":
        if isinstance(data["amount"], bool) or not isinstance(data["amount"], int) or data["amount"] < 0:
            raise HTTPException(status_code=422, detail="amount must be a non-negative integer")
        if not isinstance(data["features"], list) or not all(isinstance(item, str) for item in data["features"]):
            raise HTTPException(status_code=422, detail="features must be a list of strings")
        if not isinstance(data["excluded"], list) or not all(isinstance(item, str) for item in data["excluded"]):
            raise HTTPException(status_code=422, detail="excluded must be a list of strings")
        if not isinstance(data["popular"], bool):
            raise HTTPException(status_code=422, detail="popular must be a boolean")
    if collection in {"services", "projects", "blog"} and not safe_href(data["href"]):
        raise HTTPException(status_code=422, detail="Invalid href")


class ItemWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(min_length=1, max_length=80)
    title: str = Field(min_length=1, max_length=160)
    data: dict[str, Any]
    published: bool = True
    sort_order: int = Field(default=0, ge=0, le=100_000)

    @field_validator("slug")
    @classmethod
    def valid_slug(cls, value: str) -> str:
        if not SLUG_PATTERN.fullmatch(value):
            raise ValueError("slug must contain lowercase letters, digits, and single hyphens")
        return value

    @field_validator("title")
    @classmethod
    def strip_title(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("title cannot be blank")
        return value


class ContactSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=100)
    email: str = Field(min_length=5, max_length=254)
    subject: str = Field(min_length=3, max_length=160)
    message: str = Field(min_length=10, max_length=5000)
    website: str = Field(default="", max_length=200)

    @field_validator("name", "email", "subject", "message")
    @classmethod
    def strip_required_text(cls, value: str, info: ValidationInfo) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field cannot be blank")
        minimum = {"name": 2, "email": 5, "subject": 3, "message": 10}[info.field_name]
        if len(value) < minimum:
            raise ValueError(f"This field must contain at least {minimum} characters")
        return value

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str) -> str:
        if not EMAIL_PATTERN.fullmatch(value):
            raise ValueError("Enter a valid email address")
        return value


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


class PasswordChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=12, max_length=256)


def initialize_database(path: Path, admin_username: str, configured_password: str | None) -> str | None:
    with database(path) as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS cms_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                collection TEXT NOT NULL,
                slug TEXT NOT NULL,
                title TEXT NOT NULL,
                data_json TEXT NOT NULL,
                published INTEGER NOT NULL DEFAULT 1 CHECK (published IN (0, 1)),
                sort_order INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(collection, slug)
            );
            CREATE INDEX IF NOT EXISTS idx_cms_items_collection_order
                ON cms_items(collection, published, sort_order, id);
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS admin_sessions (
                token_hash TEXT PRIMARY KEY,
                csrf_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS contact_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                subject TEXT NOT NULL,
                message TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
                created_at TEXT NOT NULL
            );
            """
        )
        if connection.execute("SELECT COUNT(*) FROM cms_items").fetchone()[0] == 0:
            seed = json.loads(SEED_FILE.read_text(encoding="utf-8"))
            now = utc_now()
            for collection in COLLECTIONS:
                for order, item in enumerate(seed[collection]):
                    validate_content(collection, item["data"])
                    connection.execute(
                        """INSERT INTO cms_items
                           (collection, slug, title, data_json, published, sort_order, created_at, updated_at)
                           VALUES (?, ?, ?, ?, 1, ?, ?, ?)""",
                        (
                            collection,
                            item["slug"],
                            item["title"],
                            json.dumps(item["data"], ensure_ascii=False),
                            order,
                            now,
                            now,
                        ),
                    )

        if connection.execute("SELECT COUNT(*) FROM admin_users").fetchone()[0] == 0:
            password = configured_password or secrets.token_urlsafe(24)
            if len(password) < 12:
                raise RuntimeError("CMS_ADMIN_PASSWORD must contain at least 12 characters")
            connection.execute(
                "INSERT INTO admin_users (username, password_hash, created_at) VALUES (?, ?, ?)",
                (admin_username, password_hash(password), utc_now()),
            )
            return None if configured_password else password
    return None


def row_to_item(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "collection": row["collection"],
        "slug": row["slug"],
        "title": row["title"],
        "data": json.loads(row["data_json"]),
        "published": bool(row["published"]),
        "sort_order": row["sort_order"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def create_app(
    data_dir: Path | None = None,
    admin_username: str | None = None,
    admin_password: str | None = None,
) -> FastAPI:
    data_path = data_dir or Path(os.environ.get("CMS_DATA_DIR", Path(__file__).with_name("data")))
    db_path = data_path / "portfolio.sqlite3"
    username = admin_username or os.environ.get("CMS_ADMIN_USERNAME", "admin")
    configured_password = admin_password or os.environ.get("CMS_ADMIN_PASSWORD")

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        initial_password = initialize_database(db_path, username, configured_password)
        if initial_password:
            print(
                f"Initial CMS login: username={username} password={initial_password}",
                file=sys.stderr,
            )
        yield

    application = FastAPI(
        title="Raghav Gupta Portfolio CMS",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    application.state.db_path = db_path
    application.state.admin_username = username
    application.state.login_attempts = defaultdict(deque)
    application.state.contact_attempts = defaultdict(deque)
    application.state.rate_lock = threading.Lock()
    def check_origin(request: Request) -> None:
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != str(request.base_url).rstrip("/"):
            raise HTTPException(status_code=403, detail="Cross-origin request rejected")

    def require_csrf(request: Request) -> None:
        cookie_token = request.cookies.get(CSRF_COOKIE, "")
        header_token = request.headers.get("x-csrf-token", "")
        if not cookie_token or not header_token or not hmac.compare_digest(cookie_token, header_token):
            raise HTTPException(status_code=403, detail="CSRF token missing or invalid")
        check_origin(request)

    def require_admin(request: Request) -> sqlite3.Row:
        token = request.cookies.get(SESSION_COOKIE, "")
        if not token:
            raise HTTPException(status_code=401, detail="Admin login required")
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with database(db_path) as connection:
            session = connection.execute(
                "SELECT csrf_hash, expires_at FROM admin_sessions WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
        if session is None or session["expires_at"] <= utc_now():
            raise HTTPException(status_code=401, detail="Admin session expired")
        csrf = request.cookies.get(CSRF_COOKIE, "")
        csrf_hash = hashlib.sha256(csrf.encode("utf-8")).hexdigest()
        if not csrf or not hmac.compare_digest(session["csrf_hash"], csrf_hash):
            raise HTTPException(status_code=403, detail="CSRF token missing or invalid")
        return session

    def apply_rate_limit(bucket: dict[str, deque[float]], key: str, limit: int, window: int) -> bool:
        now = time.monotonic()
        with application.state.rate_lock:
            events = bucket[key]
            while events and now - events[0] >= window:
                events.popleft()
            if len(events) >= limit:
                return False
            events.append(now)
        return True

    @application.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    @application.get("/", include_in_schema=False)
    def portfolio() -> FileResponse:
        return FileResponse(PORTFOLIO_FILE, media_type="text/html")

    @application.get("/admin", include_in_schema=False)
    def admin_page() -> FileResponse:
        return FileResponse(ADMIN_FILE, media_type="text/html")

    @application.get("/api/health")
    def health() -> dict[str, str]:
        with database(db_path) as connection:
            connection.execute("SELECT 1").fetchone()
        return {"status": "ok"}

    @application.get("/api/content")
    def public_content() -> dict[str, Any]:
        with database(db_path) as connection:
            rows = connection.execute(
                """SELECT * FROM cms_items
                   WHERE published = 1
                   ORDER BY collection, sort_order, id"""
            ).fetchall()
        grouped: dict[str, list[dict[str, Any]]] = {name: [] for name in COLLECTIONS}
        for row in rows:
            item = row_to_item(row)
            grouped[item["collection"]].append(item["data"])
        result: dict[str, Any] = {}
        for collection in COLLECTIONS:
            result[collection] = (
                grouped[collection][0] if collection == "profile" and grouped[collection] else grouped[collection]
            )
        return result

    @application.post("/api/contact", status_code=status.HTTP_201_CREATED)
    def submit_contact(payload: ContactSubmission, request: Request) -> dict[str, str]:
        check_origin(request)
        if payload.website:
            return {"message": "Thanks, your message has been received."}
        if not apply_rate_limit(application.state.contact_attempts, request.client.host if request.client else "unknown", 5, CONTACT_WINDOW_SECONDS):
            raise HTTPException(status_code=429, detail="Too many messages. Try again later.")
        with database(db_path) as connection:
            connection.execute(
                """INSERT INTO contact_messages (name, email, subject, message, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (payload.name, payload.email, payload.subject, payload.message, utc_now()),
            )
        return {"message": "Thanks, your message has been received."}

    @application.get("/api/admin/csrf")
    def csrf_token(response: Response) -> dict[str, str]:
        token = secrets.token_urlsafe(32)
        response.set_cookie(
            CSRF_COOKIE,
            token,
            httponly=False,
            secure=os.environ.get("CMS_COOKIE_SECURE", "false").lower() == "true",
            samesite="strict",
            max_age=SESSION_HOURS * 3600,
            path="/",
        )
        return {"csrf_token": token}

    @application.post("/api/admin/login")
    def login(payload: LoginRequest, request: Request, response: Response) -> dict[str, str]:
        check_origin(request)
        csrf_cookie = request.cookies.get(CSRF_COOKIE, "")
        csrf_header = request.headers.get("x-csrf-token", "")
        if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
            raise HTTPException(status_code=403, detail="CSRF token missing or invalid")

        client = request.client.host if request.client else "unknown"
        if not apply_rate_limit(application.state.login_attempts, client, 5, LOGIN_WINDOW_SECONDS):
            raise HTTPException(status_code=429, detail="Too many login attempts. Try again later.")
        with database(db_path) as connection:
            user = connection.execute(
                "SELECT id, username, password_hash FROM admin_users WHERE username = ?",
                (payload.username,),
            ).fetchone()
        if user is None or not verify_password(payload.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid username or password")

        session_token = secrets.token_urlsafe(32)
        csrf_token_value = secrets.token_urlsafe(32)
        now = datetime.now(UTC)
        with database(db_path) as connection:
            connection.execute(
                "INSERT INTO admin_sessions (token_hash, csrf_hash, expires_at, created_at) VALUES (?, ?, ?, ?)",
                (
                    hashlib.sha256(session_token.encode("utf-8")).hexdigest(),
                    hashlib.sha256(csrf_token_value.encode("utf-8")).hexdigest(),
                    (now + timedelta(hours=SESSION_HOURS)).isoformat(timespec="seconds"),
                    now.isoformat(timespec="seconds"),
                ),
            )
        with application.state.rate_lock:
            application.state.login_attempts.pop(client, None)
        secure_cookie = os.environ.get("CMS_COOKIE_SECURE", "false").lower() == "true"
        response.set_cookie(
            SESSION_COOKIE,
            session_token,
            httponly=True,
            secure=secure_cookie,
            samesite="strict",
            max_age=SESSION_HOURS * 3600,
            path="/",
        )
        response.set_cookie(
            CSRF_COOKIE,
            csrf_token_value,
            httponly=False,
            secure=secure_cookie,
            samesite="strict",
            max_age=SESSION_HOURS * 3600,
            path="/",
        )
        return {"username": user["username"], "csrf_token": csrf_token_value}

    @application.post("/api/admin/logout", dependencies=[Depends(require_csrf), Depends(require_admin)])
    def logout(request: Request, response: Response) -> dict[str, str]:
        token = request.cookies.get(SESSION_COOKIE, "")
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with database(db_path) as connection:
            connection.execute("DELETE FROM admin_sessions WHERE token_hash = ?", (token_hash,))
        response.delete_cookie(SESSION_COOKIE, path="/", samesite="strict")
        response.delete_cookie(CSRF_COOKIE, path="/", samesite="strict")
        return {"message": "Logged out"}

    @application.post("/api/admin/password", dependencies=[Depends(require_csrf), Depends(require_admin)])
    def change_password(payload: PasswordChange, request: Request, response: Response) -> dict[str, str]:
        username = application.state.admin_username
        with database(db_path) as connection:
            user = connection.execute(
                "SELECT id, password_hash FROM admin_users WHERE username = ?",
                (username,),
            ).fetchone()
            if user is None or not verify_password(payload.current_password, user["password_hash"]):
                raise HTTPException(status_code=400, detail="Current password is incorrect")
            connection.execute(
                "UPDATE admin_users SET password_hash = ? WHERE id = ?",
                (password_hash(payload.new_password), user["id"]),
            )
            connection.execute("DELETE FROM admin_sessions")
        response.delete_cookie(SESSION_COOKIE, path="/", samesite="strict")
        response.delete_cookie(CSRF_COOKIE, path="/", samesite="strict")
        return {"message": "Password changed. Sign in again."}

    @application.get(
        "/api/admin/content/{collection}",
        dependencies=[Depends(require_admin)],
    )
    def admin_content(collection: str) -> list[dict[str, Any]]:
        if collection not in COLLECTIONS:
            raise HTTPException(status_code=404, detail="Unknown content collection")
        with database(db_path) as connection:
            rows = connection.execute(
                "SELECT * FROM cms_items WHERE collection = ? ORDER BY sort_order, id",
                (collection,),
            ).fetchall()
        return [row_to_item(row) for row in rows]

    @application.post(
        "/api/admin/content/{collection}",
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(require_admin), Depends(require_csrf)],
    )
    def create_content(collection: str, payload: ItemWrite) -> dict[str, Any]:
        if collection not in COLLECTIONS:
            raise HTTPException(status_code=404, detail="Unknown content collection")
        validate_content(collection, payload.data)
        if collection == "profile" and not payload.published:
            raise HTTPException(status_code=409, detail="The main profile must remain published")
        if collection == "profile":
            with database(db_path) as connection:
                if connection.execute(
                    "SELECT 1 FROM cms_items WHERE collection = 'profile' LIMIT 1"
                ).fetchone():
                    raise HTTPException(status_code=409, detail="Only one profile item is allowed")
        now = utc_now()
        try:
            with database(db_path) as connection:
                cursor = connection.execute(
                    """INSERT INTO cms_items
                       (collection, slug, title, data_json, published, sort_order, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        collection,
                        payload.slug,
                        payload.title,
                        json.dumps(payload.data, ensure_ascii=False),
                        int(payload.published),
                        payload.sort_order,
                        now,
                        now,
                    ),
                )
                row = connection.execute("SELECT * FROM cms_items WHERE id = ?", (cursor.lastrowid,)).fetchone()
        except sqlite3.IntegrityError as error:
            raise HTTPException(status_code=409, detail="That slug already exists in this collection") from error
        return row_to_item(row)

    @application.put(
        "/api/admin/content/{collection}/{item_id}",
        dependencies=[Depends(require_admin), Depends(require_csrf)],
    )
    def update_content(collection: str, item_id: int, payload: ItemWrite) -> dict[str, Any]:
        if collection not in COLLECTIONS:
            raise HTTPException(status_code=404, detail="Unknown content collection")
        validate_content(collection, payload.data)
        if collection == "profile" and not payload.published:
            raise HTTPException(status_code=409, detail="The main profile must remain published")
        try:
            with database(db_path) as connection:
                cursor = connection.execute(
                    """UPDATE cms_items SET slug = ?, title = ?, data_json = ?, published = ?,
                       sort_order = ?, updated_at = ? WHERE id = ? AND collection = ?""",
                    (
                        payload.slug,
                        payload.title,
                        json.dumps(payload.data, ensure_ascii=False),
                        int(payload.published),
                        payload.sort_order,
                        utc_now(),
                        item_id,
                        collection,
                    ),
                )
                if cursor.rowcount == 0:
                    raise HTTPException(status_code=404, detail="Content item not found")
                row = connection.execute("SELECT * FROM cms_items WHERE id = ?", (item_id,)).fetchone()
        except sqlite3.IntegrityError as error:
            raise HTTPException(status_code=409, detail="That slug already exists in this collection") from error
        return row_to_item(row)

    @application.delete(
        "/api/admin/content/{collection}/{item_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        dependencies=[Depends(require_admin), Depends(require_csrf)],
    )
    def delete_content(collection: str, item_id: int) -> Response:
        if collection not in COLLECTIONS:
            raise HTTPException(status_code=404, detail="Unknown content collection")
        with database(db_path) as connection:
            row = connection.execute(
                "SELECT slug FROM cms_items WHERE id = ? AND collection = ?",
                (item_id, collection),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Content item not found")
            if collection == "profile":
                raise HTTPException(status_code=409, detail="The profile item cannot be deleted")
            connection.execute("DELETE FROM cms_items WHERE id = ?", (item_id,))
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @application.get("/api/admin/messages", dependencies=[Depends(require_admin)])
    def list_messages() -> list[dict[str, Any]]:
        with database(db_path) as connection:
            rows = connection.execute(
                "SELECT * FROM contact_messages ORDER BY created_at DESC, id DESC LIMIT 200"
            ).fetchall()
        return [dict(row) | {"is_read": bool(row["is_read"])} for row in rows]

    @application.patch(
        "/api/admin/messages/{message_id}",
        dependencies=[Depends(require_admin), Depends(require_csrf)],
    )
    def mark_message_read(message_id: int, payload: dict[str, bool]) -> dict[str, bool]:
        is_read = payload.get("is_read")
        if not isinstance(is_read, bool):
            raise HTTPException(status_code=422, detail="is_read must be a boolean")
        with database(db_path) as connection:
            cursor = connection.execute(
                "UPDATE contact_messages SET is_read = ? WHERE id = ?",
                (int(is_read), message_id),
            )
            if cursor.rowcount == 0:
                raise HTTPException(status_code=404, detail="Message not found")
        return {"is_read": is_read}

    @application.delete(
        "/api/admin/messages/{message_id}",
        status_code=status.HTTP_204_NO_CONTENT,
        dependencies=[Depends(require_admin), Depends(require_csrf)],
    )
    def delete_message(message_id: int) -> Response:
        with database(db_path) as connection:
            cursor = connection.execute("DELETE FROM contact_messages WHERE id = ?", (message_id,))
            if cursor.rowcount == 0:
                raise HTTPException(status_code=404, detail="Message not found")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return application


app = create_app()
