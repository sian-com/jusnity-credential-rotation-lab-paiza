"""教材用の検証環境（ステージング）アプリ。ベーシック認証で保護された一覧 API を返す。

[脆弱な構成]
- 環境構築時に決めた共有の固定文字列（LAB_SHARED_BASIC_USER / LAB_SHARED_BASIC_PASSWORD）でも入れる
- 個人ごとの認証情報は、期限（expires_at）・失効（revoked_at）を見ずに照合する
- 担当者が退職済み（lab_access.staff.status = 'departed'）かどうかを見ない
"""
import base64
import binascii
import hmac
import os
from contextlib import asynccontextmanager

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

import refresh_staging

SERVICE_ID = "jusnity-staging-access-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

# 環境構築時に決めた共有の固定文字列（教材上の仮定）。変更されないまま使われ続けている
SHARED_USER = os.environ.get("LAB_SHARED_BASIC_USER", "")
SHARED_PASSWORD = os.environ.get("LAB_SHARED_BASIC_PASSWORD", "")

PUBLIC_PATHS = {"/ready"}


@asynccontextmanager
async def lifespan(_app):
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


def same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def authenticate(header: str) -> str | None:
    creds = parse_basic(header)
    if creds is None:
        return None
    user, password = creds
    if SHARED_USER and SHARED_PASSWORD and same(user, SHARED_USER) and same(password, SHARED_PASSWORD):
        return user
    with psycopg.connect(DATABASE_URL) as conn:
        row = conn.execute(
            """
            SELECT c.username
            FROM lab_access.credentials c
            WHERE c.username = %s
              AND c.password_hash = crypt(%s, c.password_hash)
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
