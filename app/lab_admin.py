"""検証環境の担当者・認証情報を管理する運用コマンド（教材用）。

使い方（app コンテナ内で実行）:
  python3 lab_admin.py onboard <staff_code> <username>   # 担当者を登録し、認証情報を発行する
  python3 lab_admin.py rotate <username>                 # 認証情報を変更する（新しいパスワードを発行）
  python3 lab_admin.py offboard <staff_code>             # 退職・異動の手続き

結果は1行の JSON で標準出力に出す。失敗したときは終了コード 2。

[脆弱な構成]
- rotate は新しいパスワードを追加するだけで、旧パスワードを無効にしない
- offboard は担当者の状態を departed にするだけで、認証情報を無効にしない
"""
import json
import os
import secrets
import sys

import psycopg

DATABASE_URL = os.environ["DATABASE_URL"]
CREDENTIAL_LIFETIME = "30 days"


def die(message: str) -> None:
    print(json.dumps({"error": message}, ensure_ascii=False), file=sys.stderr)
    sys.exit(2)


def new_password() -> str:
    return secrets.token_urlsafe(18)


def onboard(conn, staff_code: str, username: str) -> dict:
    if conn.execute("SELECT 1 FROM lab_access.staff WHERE staff_code = %s", (staff_code,)).fetchone():
        die(f"staff_code already exists: {staff_code}")
    if conn.execute("SELECT 1 FROM lab_access.credentials WHERE username = %s", (username,)).fetchone():
        die(f"username already exists: {username}")
    staff_id = conn.execute(
        "INSERT INTO lab_access.staff (staff_code, display_name, status) VALUES (%s, %s, 'active') RETURNING staff_id",
        (staff_code, f"検証担当 {staff_code}"),
    ).fetchone()[0]
    password = new_password()
    conn.execute(
        "INSERT INTO lab_access.credentials (staff_id, username, password_hash, expires_at) "
        "VALUES (%s, %s, crypt(%s, gen_salt('bf', 8)), now() + %s::interval)",
        (staff_id, username, password, CREDENTIAL_LIFETIME),
    )
    return {"staff_code": staff_code, "username": username, "password": password}


def rotate(conn, username: str) -> dict:
    row = conn.execute(
        "SELECT staff_id FROM lab_access.credentials WHERE username = %s ORDER BY cred_id DESC LIMIT 1",
        (username,),
    ).fetchone()
    if row is None:
        die(f"unknown username: {username}")
    password = new_password()
    # 新しい認証情報を追加するだけで、旧い認証情報はそのまま残る
    conn.execute(
        "INSERT INTO lab_access.credentials (staff_id, username, password_hash, expires_at) "
        "VALUES (%s, %s, crypt(%s, gen_salt('bf', 8)), now() + %s::interval)",
        (row[0], username, password, CREDENTIAL_LIFETIME),
    )
    return {"username": username, "password": password}


def offboard(conn, staff_code: str) -> dict:
    row = conn.execute(
        "UPDATE lab_access.staff SET status = 'departed', departed_on = current_date "
        "WHERE staff_code = %s RETURNING staff_id",
        (staff_code,),
    ).fetchone()
    if row is None:
        die(f"unknown staff_code: {staff_code}")
    # 担当者の状態を変えるだけで、認証情報には触れない
    return {"staff_code": staff_code, "status": "departed"}


def main(argv: list[str]) -> None:
    commands = {"onboard": (onboard, 2), "rotate": (rotate, 1), "offboard": (offboard, 1)}
    if len(argv) < 2 or argv[1] not in commands or len(argv) - 2 != commands[argv[1]][1]:
        die("usage: lab_admin.py onboard <staff_code> <username> | rotate <username> | offboard <staff_code>")
    func, _ = commands[argv[1]]
    with psycopg.connect(DATABASE_URL) as conn:
        result = func(conn, *argv[2:])
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv)
