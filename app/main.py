"""教材用の検証環境（ステージング）アプリ。ベーシック認証で保護された一覧 API を返す。

[修正済みの構成]
- 認証情報層：共有の固定文字列による認証を廃止。個人ごとの認証情報だけを照合し、
  期限切れ（expires_at <= now()）・失効済み（revoked_at IS NOT NULL）は拒否する
- 権限運用層：担当者が在籍中（lab_access.staff.status = 'active'）でなければ拒否する
"""
import base64
import binascii
import os
from contextlib import asynccontextmanager

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

import refresh_staging

SERVICE_ID = "jusnity-staging-access-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]

PUBLIC_PATHS = {"/ready"}


@asynccontextmanager
async def lifespan(_app):
    # 起動時に1回複製する。未分類の列があれば UnclassifiedColumnError でアプリの起動そのものを止める
    # （フェイルクローズ。理由は `docker compose logs app` に出る。単独実行の refresh_staging.py は終了コード 3）
    await run_in_threadpool(refresh_staging.run, DATABASE_URL)
    yield


app = FastAPI(
    title="lab staging portal",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


def parse_basic(header: str) -> tuple[str, str] | None:
    scheme, _, param = header.partition(" ")
    if scheme.lower() != "basic" or not param.strip():
        return None
    try:
        decoded = base64.b64decode(param.strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    user, sep, password = decoded.partition(":")
    if not sep or not user or not password:
        return None
    return user, password


def authenticate(header: str) -> str | None:
    creds = parse_basic(header)
    if creds is None:
        return None
    user, password = creds
    with psycopg.connect(DATABASE_URL) as conn:
        row = conn.execute(
            """
            SELECT c.username
            FROM lab_access.credentials c
            JOIN lab_access.staff s ON s.staff_id = c.staff_id
            WHERE c.username = %s
              AND c.password_hash = crypt(%s, c.password_hash)
              -- 認証情報層：失効済み・期限切れは使えない
              AND c.revoked_at IS NULL
              AND c.expires_at > now()
              -- 権限運用層：在籍中の担当者の認証情報だけを認める
              AND s.status = 'active'
            LIMIT 1
            """,
            (user, password),
        ).fetchone()
    return row[0] if row else None


def unauthorized() -> JSONResponse:
    return JSONResponse(
        {"detail": "authentication_required"},
        status_code=401,
        headers={"WWW-Authenticate": 'Basic realm="lab-staging", charset="UTF-8"'},
    )


@app.middleware("http")
async def basic_auth_gate(request: Request, call_next):
    if request.url.path in PUBLIC_PATHS:
        response = await call_next(request)
    else:
        user = await run_in_threadpool(authenticate, request.headers.get("authorization", ""))
        if user is None:
            response = unauthorized()
        else:
            response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


def fetch_all(query: str) -> list[dict]:
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        return conn.execute(query).fetchall()


@app.get("/ready")
def ready():
    try:
        with psycopg.connect(DATABASE_URL, connect_timeout=2) as conn:
            members = conn.execute("SELECT count(*) FROM lab_staging.members").fetchone()[0]
    except psycopg.Error:
        return JSONResponse({"service": SERVICE_ID, "status": "starting"}, status_code=503)
    return {"service": SERVICE_ID, "variant": VARIANT, "staging_members": members}


@app.get("/whoami")
def whoami(request: Request):
    creds = parse_basic(request.headers.get("authorization", ""))
    return {"username": creds[0] if creds else None}


@app.get("/records/members")
def staging_members():
    items = fetch_all("SELECT * FROM lab_staging.members ORDER BY 1")
    return {"count": len(items), "items": items}


@app.get("/records/org-contacts")
def staging_org_contacts():
    items = fetch_all("SELECT * FROM lab_staging.org_contacts ORDER BY 1")
    return {"count": len(items), "items": items}
