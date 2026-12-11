"""本番相当データ（lab_prod）をマスクして検証環境（lab_staging）へ複製するジョブ。

アプリの起動時に1回実行される。手動でも `python3 refresh_staging.py` で再実行できる。

[修正済みの構成]
- マスク規則は「すべての列を分類する許可リスト」方式。各列に keep / mask_* / null のどれかを必ず決める。
- 本番側に分類されていない列があれば、何も変更せずに失敗する（終了コード 3。フェイルクローズ）。
  列が増えたら、ここで分類を決めるまで検証環境の複製は更新されない。
- POLICY に無い表は複製しない。
"""
import os
import sys
import time

import psycopg
from psycopg import sql


class UnclassifiedColumnError(RuntimeError):
    pass


def keep(row, value):
    return value


def mask_password(row, value):
    # 複製先は LIKE で NOT NULL 制約も写すため、NULL ではなく固定の置換値にする
    return "(masked)"


def mask_name(row, value):
    return f"会員{row['member_id']:04d}"


def mask_address(row, value):
    return "東京都サンプル区（マスク済み）"


def mask_phone(row, value):
    return None if value is None else "090-0000-0000"


def mask_member_email(row, value):
    return f"member{row['member_id']:04d}@example.invalid"


def mask_member_sub_email(row, value):
    return None if value is None else f"member{row['member_id']:04d}.sub@example.invalid"


def mask_kana(row, value):
    return "マスク済み"


def mask_billing_email(row, value):
    return f"billing{row['org_id']:02d}@example.invalid"


# 列ごとの分類（許可リスト）。ここに無い列が本番側にあれば複製を止める
POLICY = {
    "members": {
        "member_id": keep,
        "user_code": keep,
        "nickname": keep,
        "full_name": mask_name,
        "address": mask_address,
        "phone": mask_phone,
        "main_email": mask_member_email,
        "sub_email": mask_member_sub_email,
        "password_hash": mask_password,
        "skill_score": keep,
        "joined_on": keep,
    },
    "org_contacts": {
        "org_id": keep,
        "org_code": keep,
        "org_name": keep,
        "contact_dept": keep,
        "contact_title": keep,
        "contact_name_kana": mask_kana,
        "contact_mobile": mask_phone,
        "billing_email": mask_billing_email,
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
        # 先にすべての表の列を確かめる。1列でも未分類なら、検証環境には何も書かない
        columns = {}
        for table, rules in POLICY.items():
            cols = prod_columns(conn, table)
            unclassified = [c for c in cols if c not in rules]
            if unclassified:
                raise UnclassifiedColumnError(
                    f"refresh aborted: unclassified column(s) lab_prod.{table}: {', '.join(unclassified)}"
                )
            columns[table] = cols

        for table, cols in columns.items():
            rules = POLICY[table]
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
                out_rows.append([rules[c](row, row[c]) for c in cols])
            with conn.cursor() as cur:
                cur.executemany(insert, out_rows)
            copied[table] = len(out_rows)
    return copied


if __name__ == "__main__":
    try:
        result = run(os.environ["DATABASE_URL"])
    except UnclassifiedColumnError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(3)
    print(f"staging refreshed: {result}", file=sys.stderr)
