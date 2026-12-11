"""本番相当データ（lab_prod）をマスクして検証環境（lab_staging）へ複製するジョブ。

アプリの起動時に1回実行される。手動でも `python3 refresh_staging.py` で再実行できる。

[脆弱な構成] マスク規則は「マスクする列の一覧（拒否リスト）」で、一覧に無い列はそのまま複製する。
規則を作った後で本番側に追加された列（サブメールアドレス）や表（法人取引先の担当者）は、
規則が更新されないまま素通しで検証環境に入る。
"""
import os
import sys
import time

import psycopg
from psycopg import sql

TABLES = ["members", "org_contacts"]


def mask_name(row):
    return f"会員{row['member_id']:04d}"


def mask_address(row):
    return "東京都サンプル区（マスク済み）"


def mask_phone(row):
    return "090-0000-0000"


def mask_main_email(row):
    return f"member{row['member_id']:04d}@example.invalid"


def mask_password(row):
    # 複製先は LIKE で NOT NULL 制約も写すため、NULL ではなく固定の置換値にする
    return "(masked)"


# 環境構築時に決めたマスク規則。ここに書かれた列だけがマスクされる
MASK_RULES = {
    "members": {
        "full_name": mask_name,
        "address": mask_address,
        "phone": mask_phone,
        "main_email": mask_main_email,
        "password_hash": mask_password,
    },
}


def connect(dsn: str, attempts: int = 30) -> psycopg.Connection:
    last = None
    for _ in range(attempts):
        try:
            return psycopg.connect(dsn)
        except psycopg.OperationalError as exc:
            last = exc
            time.sleep(1)
    raise last


def prod_columns(conn, table: str) -> list[str]:
    rows = conn.execute(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_schema = 'lab_prod' AND table_name = %s ORDER BY ordinal_position",
        (table,),
    ).fetchall()
    return [r[0] for r in rows]


def run(dsn: str) -> dict:
    copied = {}
    with connect(dsn) as conn:
        for table in TABLES:
            cols = prod_columns(conn, table)
            rules = MASK_RULES.get(table, {})
            src = conn.execute(
                sql.SQL("SELECT {} FROM lab_prod.{} ORDER BY 1").format(
                    sql.SQL(", ").join(sql.Identifier(c) for c in cols), sql.Identifier(table)
                )
            ).fetchall()
            conn.execute(sql.SQL("DROP TABLE IF EXISTS lab_staging.{}").format(sql.Identifier(table)))
            conn.execute(
                sql.SQL("CREATE TABLE lab_staging.{} (LIKE lab_prod.{})").format(
                    sql.Identifier(table), sql.Identifier(table)
                )
            )
            insert = sql.SQL("INSERT INTO lab_staging.{} ({}) VALUES ({})").format(
                sql.Identifier(table),
                sql.SQL(", ").join(sql.Identifier(c) for c in cols),
                sql.SQL(", ").join(sql.Placeholder() for _ in cols),
            )
            out_rows = []
            for values in src:
                row = dict(zip(cols, values))
                # 規則に無い列は、そのままの値で複製される
                out_rows.append([rules[c](row) if c in rules else row[c] for c in cols])
            with conn.cursor() as cur:
                cur.executemany(insert, out_rows)
            copied[table] = len(out_rows)
    return copied


if __name__ == "__main__":
    result = run(os.environ["DATABASE_URL"])
    print(f"staging refreshed: {result}", file=sys.stderr)
