"""demo-insight: 教材用の架空の分析ツール（社内のデータ分析用 BI ツールを模したもの）。

実在する製品のコードやその脆弱性を写したものではありません。
このディレクトリは「ベンダーから受け取ったリリース」という設定で、ラボの利用者は通常ここを直さず、
版を上げる（vendor/ の別リリースに切り替える）ことで修正を取り込みます。
"""
import hashlib
import logging
import os
import re
import secrets
from contextlib import asynccontextmanager
from datetime import date, datetime
from decimal import Decimal

import psycopg
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from . import __version__

PRODUCT = "demo-insight"
META_URL = os.environ["INSIGHT_META_URL"]
DATASOURCE_URL = os.environ["INSIGHT_DATASOURCE_URL"]
LAB_ID = os.environ.get("LAB_ID", "unset")
AUDIT_EVENTS_ENABLED = os.environ.get("AUDIT_EVENTS_ENABLED", "false").strip().lower() == "true"
AUDIT_RETENTION_DAYS = int(os.environ.get("AUDIT_RETENTION_DAYS", "0") or "0")
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")
ROW_LIMIT = 100

log = logging.getLogger("demo_insight")
logging.basicConfig(level=logging.INFO)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def password_digest(salt: str, password: str) -> str:
    # 教材用の簡易な方式。実運用では argon2 や bcrypt などの遅いハッシュを使う。
    return sha256_hex(f"{salt}:{password}")


def meta_conn():
    return psycopg.connect(META_URL, autocommit=True, connect_timeout=5)


def plain(value):
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    return value


def audit(kind: str, outcome: str, actor_id=None, target: str = "") -> None:
    """監査イベントを1件書く。AUDIT_EVENTS_ENABLED=true のときだけ動く（既定は無効）。"""
    if not AUDIT_EVENTS_ENABLED:
        return
    try:
        with meta_conn() as conn:
            conn.execute(
                "INSERT INTO insight_meta.audit_events (event_kind, outcome, actor_user_id, target) VALUES (%s, %s, %s, %s)",
                (kind, outcome, actor_id, target),
            )
    except psycopg.Error as exc:
        log.error("audit write failed: sqlstate=%s", exc.sqlstate)


def purge_old_audit_events() -> None:
    """AUDIT_RETENTION_DAYS より古い監査イベントを起動時に消す（0 以下なら何もしない）。"""
    if AUDIT_RETENTION_DAYS <= 0:
        return
    try:
        with meta_conn() as conn:
            cur = conn.execute(
                "DELETE FROM insight_meta.audit_events WHERE occurred_at < now() - make_interval(days => %s)",
                (AUDIT_RETENTION_DAYS,),
            )
            log.warning("audit retention: removed %s events older than %s days", cur.rowcount, AUDIT_RETENTION_DAYS)
    except psycopg.Error as exc:
        log.warning("audit retention skipped: sqlstate=%s", exc.sqlstate)


@asynccontextmanager
async def lifespan(_app):
    purge_old_audit_events()
    yield


app = FastAPI(title=PRODUCT, version=__version__, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


def current_user(session_token, api_key):
    if session_token:
        sql = (
            "SELECT u.user_id, u.username, u.role FROM insight_meta.sessions s "
            "JOIN insight_meta.users u ON u.user_id = s.user_id "
            "WHERE s.token_hash = %s AND NOT s.revoked AND u.is_active"
        )
        token = session_token
    elif api_key:
        sql = (
            "SELECT u.user_id, u.username, u.role FROM insight_meta.api_keys k "
            "JOIN insight_meta.users u ON u.user_id = k.user_id "
            "WHERE k.key_hash = %s AND NOT k.revoked AND u.is_active"
        )
        token = api_key
    else:
        return None
    with meta_conn() as conn:
        row = conn.execute(sql, (sha256_hex(token),)).fetchone()
    if row is None:
        return None
    return {"user_id": row[0], "username": row[1], "role": row[2]}


def require_user(session_token, api_key):
    user = current_user(session_token, api_key)
    if user is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return user


def require_admin(session_token, api_key, kind: str, target: str):
    user = current_user(session_token, api_key)
    if user is None:
        audit(kind, "denied_unauthenticated", None, target)
        raise HTTPException(status_code=401, detail="authentication_required")
    if user["role"] != "admin":
        audit(kind, "denied_forbidden", user["user_id"], target)
        raise HTTPException(status_code=403, detail="admin_required")
    return user


def run_readonly(sql: str):
    """分析用のデータ接続（INSIGHT_DATASOURCE_URL）で、読み取り専用のトランザクションとして実行する。"""
    with psycopg.connect(DATASOURCE_URL, connect_timeout=5) as conn:
        try:
            conn.execute("SET TRANSACTION READ ONLY")
            cur = conn.execute(sql)
            cols = [d.name for d in cur.description] if cur.description else []
            rows = [{c: plain(v) for c, v in zip(cols, r)} for r in cur.fetchmany(ROW_LIMIT)] if cols else []
        finally:
            conn.rollback()
    return cols, rows


class LoginBody(BaseModel):
    username: str
    password: str


class NewUser(BaseModel):
    username: str
    password: str
    role: str = "analyst"


class NewApiKey(BaseModel):
    label: str = "default"


class NativeQuery(BaseModel):
    sql: str


@app.get("/api/health")
def health():
    try:
        with meta_conn() as conn:
            conn.execute("SELECT 1")
    except psycopg.Error:
        raise HTTPException(status_code=503, detail="meta_db_unavailable")
    return {"product": PRODUCT, "version": __version__, "lab": LAB_ID, "status": "ok"}


@app.get("/api/version")
def version():
    return {"product": PRODUCT, "version": __version__}


@app.post("/api/session")
def login(body: LoginBody):
    with meta_conn() as conn:
        row = conn.execute(
            "SELECT user_id, password_salt, password_hash, is_active FROM insight_meta.users WHERE username = %s",
            (body.username,),
        ).fetchone()
        ok = bool(row) and bool(row[3]) and secrets.compare_digest(password_digest(row[1], body.password), row[2])
        if not ok:
            audit("session_login", "denied", None, f"user:{row[0]}" if row else "user:unknown")
            raise HTTPException(status_code=401, detail="invalid_credentials")
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO insight_meta.sessions (user_id, token_hash) VALUES (%s, %s)",
            (row[0], sha256_hex(token)),
        )
    audit("session_login", "allowed", row[0], f"user:{row[0]}")
    return {"session": token}


@app.get("/api/whoami")
def whoami(x_insight_session: str | None = Header(default=None), x_api_key: str | None = Header(default=None)):
    return require_user(x_insight_session, x_api_key)


@app.get("/api/admin/users")
def list_users(x_insight_session: str | None = Header(default=None), x_api_key: str | None = Header(default=None)):
    require_admin(x_insight_session, x_api_key, "admin_user_list", "users")
    with meta_conn() as conn:
        rows = conn.execute(
            "SELECT user_id, username, role, is_active, created_via FROM insight_meta.users ORDER BY user_id"
        ).fetchall()
    return {"users": [dict(zip(("user_id", "username", "role", "is_active", "created_via"), r)) for r in rows]}


@app.post("/api/admin/users", status_code=201)
def create_user(body: NewUser, x_insight_session: str | None = Header(default=None), x_api_key: str | None = Header(default=None)):
    actor = current_user(x_insight_session, x_api_key)
    # 1.4.2 の欠陥（教材用の架空の勧告 LAB-ADV-0001）：
    # 一覧（GET）は管理者かどうかを確かめるが、作成（POST）は確かめていない。
    # 認証なしでも管理者アカウントを作れてしまう。
    if not USERNAME_RE.match(body.username) or body.role not in ("admin", "analyst") or len(body.password) < 8:
        raise HTTPException(status_code=422, detail="invalid_user")
    salt = secrets.token_hex(8)
    created_via = "admin_api" if actor else "admin_api_noauth"
    try:
        with meta_conn() as conn:
            row = conn.execute(
                "INSERT INTO insight_meta.users (username, password_salt, password_hash, role, created_by, created_via) "
                "VALUES (%s, %s, %s, %s, %s, %s) RETURNING user_id",
                (body.username, salt, password_digest(salt, body.password), body.role,
                 actor["user_id"] if actor else None, created_via),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="username_taken")
    audit("admin_user_create", "allowed", actor["user_id"] if actor else None, f"user:{row[0]}")
    return {"user_id": row[0], "username": body.username, "role": body.role}


@app.post("/api/admin/api-keys", status_code=201)
def create_api_key(body: NewApiKey, x_insight_session: str | None = Header(default=None), x_api_key: str | None = Header(default=None)):
    actor = require_admin(x_insight_session, x_api_key, "api_key_create", "api_keys")
    key = "dik_" + secrets.token_urlsafe(24)
    with meta_conn() as conn:
        row = conn.execute(
            "INSERT INTO insight_meta.api_keys (user_id, label, key_hash) VALUES (%s, %s, %s) RETURNING key_id",
            (actor["user_id"], body.label[:64], sha256_hex(key)),
        ).fetchone()
    audit("api_key_create", "allowed", actor["user_id"], f"key:{row[0]}")
    return {"key_id": row[0], "api_key": key}


@app.get("/api/questions")
def list_questions(x_insight_session: str | None = Header(default=None), x_api_key: str | None = Header(default=None)):
    require_user(x_insight_session, x_api_key)
    with meta_conn() as conn:
        rows = conn.execute("SELECT question_id, title FROM insight_meta.saved_questions ORDER BY question_id").fetchall()
    return {"questions": [{"question_id": r[0], "title": r[1]} for r in rows]}


@app.get("/api/questions/{question_id}/run")
def run_question(question_id: int, x_insight_session: str | None = Header(default=None), x_api_key: str | None = Header(default=None)):
    user = require_user(x_insight_session, x_api_key)
    with meta_conn() as conn:
        row = conn.execute("SELECT sql FROM insight_meta.saved_questions WHERE question_id = %s", (question_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="question_not_found")
    try:
        cols, rows = run_readonly(row[0])
    except psycopg.Error as exc:
        audit("question_run", "error", user["user_id"], f"question:{question_id}")
        raise HTTPException(status_code=400, detail={"error": "query_failed", "sqlstate": exc.sqlstate})
    audit("question_run", "allowed", user["user_id"], f"question:{question_id}")
    return {"columns": cols, "rows": rows, "row_count": len(rows)}


@app.post("/api/native-query")
def native_query(body: NativeQuery, x_insight_session: str | None = Header(default=None), x_api_key: str | None = Header(default=None)):
    """管理者向けの自由な SQL（BI ツールによくある機能）。データ接続の権限の範囲で動く。"""
    target = f"sql_sha256:{sha256_hex(body.sql)[:16]}"
    actor = require_admin(x_insight_session, x_api_key, "native_query", target)
    try:
        cols, rows = run_readonly(body.sql)
    except psycopg.Error as exc:
        audit("native_query", "error", actor["user_id"], target)
        raise HTTPException(status_code=400, detail={"error": "query_failed", "sqlstate": exc.sqlstate})
    audit("native_query", "allowed", actor["user_id"], target)
    return {"columns": cols, "rows": rows, "row_count": len(rows)}
