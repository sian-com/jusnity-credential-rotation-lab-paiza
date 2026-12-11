"""検証環境の担当者・認証情報を管理する運用コマンド（教材用）。

使い方（app コンテナ内で実行）:
  python3 lab_admin.py onboard <staff_code> <username>   # 担当者を登録し、認証情報を発行する
  python3 lab_admin.py rotate <username>                 # 認証情報を変更する（新しいパスワードを発行）
  python3 lab_admin.py offboard <staff_code>             # 退職・異動の手続き

結果は1行の JSON で標準出力に出す。失敗したときは終了コード 2。

[修正済みの構成]
- rotate：在籍中の担当者だけが対象。同じトランザクションの中で、旧い認証情報をすべて失効させてから新しいパスワードを発行する
- offboard：担当者を departed にすると同時に、その担当者の認証情報をすべて失効させる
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
        "SELECT c.staff_id, s.status FROM lab_access.credentials c JOIN lab_access.staff s USING (staff_id) "
        "WHERE c.username = %s ORDER BY c.cred_id DESC LIMIT 1",
        (username,),
    ).fetchone()
    if row is None:
        die(f"unknown username: {username}")
    # credentials.username には UNIQUE 制約が無い（rotate で同じ名前の行が増えるため）。
    # 同じユーザー名が複数の担当者に使われていたら、どの担当者の認証情報かを決められないので止める
    owners = conn.execute(
        "SELECT count(DISTINCT staff_id) FROM lab_access.credentials WHERE username = %s", (username,)
    ).fetchone()[0]
    if owners != 1:
        die(f"username is used by more than one staff: {username}")
    # 退職済み（在籍中でない）担当者には新しい認証情報を発行しない
    if row[1] != "active":
        die(f"staff is not active: {username}")
    # その担当者の旧い認証情報をすべて失効させる（新しいパスワードの発行と同じトランザクション）。
    # 失効は staff_id でも絞り、別の担当者の認証情報には触れない
    revoked = conn.execute(
        "UPDATE lab_access.credentials SET revoked_at = now() "
        "WHERE staff_id = %s AND username = %s AND revoked_at IS NULL",
        (row[0], username),
    ).rowcount
    password = new_password()
    conn.execute(
        "INSERT INTO lab_access.credentials (staff_id, username, password_hash, expires_at) "
        "VALUES (%s, %s, crypt(%s, gen_salt('bf', 8)), now() + %s::interval)",
        (row[0], username, password, CREDENTIAL_LIFETIME),
    )
    return {"username": username, "password": password, "revoked_credentials": revoked}


def offboard(conn, staff_code: str) -> dict:
    row = conn.execute(
        "UPDATE lab_access.staff SET status = 'departed', departed_on = current_date "
        "WHERE staff_code = %s RETURNING staff_id",
        (staff_code,),
    ).fetchone()
    if row is None:
        die(f"unknown staff_code: {staff_code}")
    # 退職・異動と同時に、その担当者の認証情報をすべて失効させる
    revoked = conn.execute(
        "UPDATE lab_access.credentials SET revoked_at = now() WHERE staff_id = %s AND revoked_at IS NULL",
        (row[0],),
    ).rowcount
    return {"staff_code": staff_code, "status": "departed", "revoked_credentials": revoked}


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
