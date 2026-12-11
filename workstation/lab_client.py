#!/usr/bin/env python3
"""内部専用の接続経路（workstation コンテナ）から検証環境へリクエストを送る小さなクライアント。

使い方（ホストから）:
  docker compose exec workstation python3 /opt/lab/lab_client.py get /records/members --user dev_alpha --password alpha-demo-pass
  echo '[{"path": "/ready"}]' | docker compose exec -T workstation python3 /opt/lab/lab_client.py batch

batch は JSON の配列（path / user / password / raw_auth）を標準入力から読み、結果の配列を JSON で出す。
"""
import argparse
import base64
import json
import sys
import urllib.error
import urllib.request

DEFAULT_BASE = "http://gateway:8080"


def send(base: str, path: str, user=None, password=None, raw_auth=None, timeout: float = 5.0) -> dict:
    req = urllib.request.Request(base + path)
    if raw_auth is not None:
        req.add_header("Authorization", raw_auth)
    elif user is not None:
        pair = f"{user}:{password or ''}".encode("utf-8")
        req.add_header("Authorization", "Basic " + base64.b64encode(pair).decode("ascii"))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"status": resp.status, "headers": dict(resp.headers), "body": resp.read().decode("utf-8", "replace")}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "headers": dict(exc.headers), "body": exc.read().decode("utf-8", "replace")}
    except Exception as exc:  # 接続できない・名前解決できない等は status=-1 で返す
        return {"status": -1, "headers": {}, "body": f"ERR {type(exc).__name__}: {exc}"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default=DEFAULT_BASE)
    sub = parser.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("get")
    g.add_argument("path")
    g.add_argument("--user")
    g.add_argument("--password")
    sub.add_parser("batch")
    args = parser.parse_args()

    if args.cmd == "get":
        res = send(args.base, args.path, args.user, args.password)
        print(f"HTTP {res['status']}")
        print(res["body"])
        return 0 if 200 <= res["status"] < 300 else 1

    specs = json.load(sys.stdin)
    out = [
        send(args.base, s["path"], s.get("user"), s.get("password"), s.get("raw_auth"))
        for s in specs
    ]
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
