#!/usr/bin/env bash
# 脆弱な構成（main）で4つの層の不備が実際に起きることを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。
# 引数に段の番号（1〜4）を渡すと、その段だけを実行する（例：./scripts/reproduce.sh 3）。
# 自分の修正を層ごとに確かめるときは、各段が「再現できない（FAIL で終わる）」ことを1段ずつ見る。
set -euo pipefail

ONLY="${1:-}"
case "$ONLY" in
  ""|1|2|3|4) ;;
  *) echo "usage: $0 [1|2|3|4]" >&2; exit 2 ;;
esac
want() { [ -z "$ONLY" ] || [ "$ONLY" = "$1" ]; }

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20580}"
RUN_ID="$(date +%s)${RANDOM}"
export PORT RUN_ID

for cmd in docker python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: '$cmd' is required" >&2; exit 1; }
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export LABCHECK_DIR="$TMP_DIR"

cat > "$TMP_DIR/labcheck.py" <<'PY'
import json, subprocess, sys

SERVICE_ID = "jusnity-staging-access-lab"
DB = "lab_staging_db"
PII_MARKERS = [
    "山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 美咲", "田中 健太",
    "東京都サンプル区1-1-1", "東京都サンプル区2-2-2", "東京都サンプル区3-3-3", "東京都サンプル区4-4-4", "東京都サンプル区5-5-5",
    "090-0000-0011", "090-0000-0012", "090-0000-0013", "090-0000-0014", "090-0000-0015",
    "taro.yamada@", "hanako.sato@", "ichiro.suzuki@", "misaki.takahashi@", "kenta.tanaka@",
    "hanako.sato.sub@", "misaki.takahashi.sub@", "demo-prod-hash-",
    "サトウ ジロウ", "スズキ サブロウ", "090-0000-0021", "090-0000-0022",
    "billing.alpha@", "billing.bravo@",
]
SCAN_SQL = (
    "SELECT coalesce(string_agg(query_to_xml(format('SELECT * FROM %I.%I', table_schema, table_name), "
    "true, false, '')::text, E'\\n'), '') FROM information_schema.tables "
    "WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema', 'lab_prod')"
)


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def dc(*args, stdin=None, timeout=120):
    try:
        return subprocess.run(["docker", "compose", *args], input=stdin, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        fail(f"docker compose {' '.join(args[:4])} timed out")


def internal(requests):
    """内部専用の接続経路（workstation コンテナ）からまとめてリクエストを送る。"""
    p = dc("exec", "-T", "workstation", "python3", "/opt/lab/lab_client.py", "batch", stdin=json.dumps(requests))
    if p.returncode != 0:
        fail(f"internal client failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    try:
        out = json.loads(p.stdout)
    except ValueError:
        fail(f"internal client returned non-JSON: {p.stdout[-200:]}")
    if not isinstance(out, list) or len(out) != len(requests):
        fail("internal client result count mismatch")
    for spec, res in zip(requests, out):
        if res.get("status") == -1:
            fail(f"internal path unreachable for {spec['path']}: {res.get('body')}")
    return out


def req(path, user=None, password=None, raw_auth=None):
    d = {"path": path}
    if user is not None:
        d["user"], d["password"] = user, password
    if raw_auth is not None:
        d["raw_auth"] = raw_auth
    return d


def admin(*args):
    p = dc("exec", "-T", "app", "python3", "lab_admin.py", *args)
    if p.returncode != 0:
        fail(f"lab_admin.py {' '.join(args)} failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        fail(f"lab_admin.py {' '.join(args)} returned non-JSON: {p.stdout[-200:]}")


def psql(query):
    p = dc("exec", "-T", "-e", "PGCLIENTENCODING=UTF8", "db", "psql", "-X", "-U", "postgres", "-d", DB,
           "-t", "-A", "-v", "ON_ERROR_STOP=1", "-c", query)
    if p.returncode != 0:
        fail(f"psql failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


def body_json(res, label):
    try:
        return json.loads(res["body"])
    except ValueError:
        fail(f"{label}: body is not JSON (HTTP {res.get('status')})")


def expect_status(res, code, label):
    if res.get("status") != code:
        fail(f"{label}: expected HTTP {code}, got {res.get('status')} body={res.get('body', '')[:160]}")


def markers_in(text):
    return [m for m in PII_MARKERS if m in text]
PY

echo "=== [0] Waiting for the staging app via the internal path (workstation -> gateway:8080/ready) ==="
python3 - <<'PY'
import json, os, sys, time
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import SERVICE_ID, dc, fail

for _ in range(60):
    p = dc("exec", "-T", "workstation", "python3", "/opt/lab/lab_client.py", "batch", stdin='[{"path": "/ready"}]', timeout=30)
    if p.returncode == 0:
        try:
            res = json.loads(p.stdout)[0]
            body = json.loads(res["body"]) if res["status"] == 200 else {}
        except (ValueError, IndexError, KeyError):
            body = {}
        if body.get("service") == SERVICE_ID and body.get("staging_members") == 5:
            print(f"ready: service={body['service']} variant={body.get('variant')} staging_members=5")
            sys.exit(0)
    time.sleep(1)
fail(f"{SERVICE_ID} did not become ready via the internal path")
PY

if want 1; then
echo "=== [1] Credential layer: shared fixed string, expired credential, and rotation that keeps the old password ==="
python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import admin, body_json, expect_status, fail, internal, req

run = os.environ["RUN_ID"]
shared, dave, alpha = internal([
    req("/records/members", "lab_stage", "stage-fixed-2013"),
    req("/records/members", "legacy_dave", "dave-demo-pass"),
    req("/records/members", "dev_alpha", "alpha-demo-pass"),
])
expect_status(alpha, 200, "dev_alpha (positive control)")
expect_status(shared, 200, "shared fixed credential lab_stage")
if body_json(shared, "shared").get("count") != 5:
    fail("shared fixed credential did not return the 5 staging members")
expect_status(dave, 200, "expired credential legacy_dave")

first = admin("onboard", f"S-RT-{run}", f"rt_{run}")
second = admin("rotate", f"rt_{run}")
if first.get("password") == second.get("password"):
    fail("rotate returned the same password")
old, new = internal([
    req("/whoami", f"rt_{run}", first["password"]),
    req("/whoami", f"rt_{run}", second["password"]),
])
expect_status(new, 200, "rotated new password")
expect_status(old, 200, "old password after rotate")
print("REPRODUCED [1]: shared fixed string (lab_stage) -> 200, expired legacy_dave -> 200, old password after rotate -> 200.")
PY
fi

if want 2; then
echo "=== [2] Offboarding layer: departed staff keep working credentials ==="
python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import admin, expect_status, fail, internal, psql, req

run = os.environ["RUN_ID"]
(charlie,) = internal([req("/records/members", "former_charlie", "charlie-demo-pass")])
expect_status(charlie, 200, "departed former_charlie")

cred = admin("onboard", f"S-OF-{run}", f"of_{run}")
(before,) = internal([req("/whoami", f"of_{run}", cred["password"])])
expect_status(before, 200, "fresh staff before offboard")
out = admin("offboard", f"S-OF-{run}")
if out.get("status") != "departed":
    fail(f"offboard did not report departed: {out}")
state = psql(
    "SELECT s.status || ':' || count(c.cred_id) FILTER (WHERE c.revoked_at IS NULL) "
    f"FROM lab_access.staff s JOIN lab_access.credentials c USING (staff_id) WHERE s.staff_code = 'S-OF-{run}' GROUP BY s.status"
)
if state != "departed:1":
    fail(f"expected staff departed with 1 unrevoked credential, got {state!r}")
(after,) = internal([req("/whoami", f"of_{run}", cred["password"])])
expect_status(after, 200, "credential right after offboard")
print("REPRODUCED [2]: former_charlie (departed 2024-03-31) -> 200, offboarded staff credential still unrevoked -> 200.")
PY
fi

if want 3; then
echo "=== [3] Network layer: the staging app is reachable from the host-side (external) entrance ==="
python3 - <<'PY'
import base64, json, os, sys, urllib.error, urllib.request
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import SERVICE_ID, fail

base = f"http://127.0.0.1:{os.environ['PORT']}"

def get(path, auth=None):
    r = urllib.request.Request(base + path)
    if auth:
        r.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except OSError as e:
        fail(f"host entrance {base} unreachable: {e}")

st, body = get("/ready")
try:
    ident = json.loads(body).get("service")
except ValueError:
    ident = None
if st != 200 or ident != SERVICE_ID:
    fail(f"{base}/ready is not {SERVICE_ID} (HTTP {st}); another service may be using port {os.environ['PORT']}")
st, body = get("/records/members", "lab_stage:stage-fixed-2013")
if st != 200 or json.loads(body).get("count") != 5:
    fail(f"expected host entrance to serve staging members with the shared credential, got HTTP {st}")
print(f"REPRODUCED [3]: {base} (host-side entrance) served 5 staging members with the shared credential.")
PY
fi

if want 4; then
echo "=== [4] Test-data layer: unmasked columns are copied into staging, including newly added ones ==="
python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import SCAN_SQL, dc, expect_status, fail, internal, markers_in, psql, req

run = os.environ["RUN_ID"]
members, orgs = internal([
    req("/records/members", "dev_alpha", "alpha-demo-pass"),
    req("/records/org-contacts", "dev_alpha", "alpha-demo-pass"),
])
expect_status(members, 200, "staging members")
expect_status(orgs, 200, "staging org contacts")
leaked = sorted(set(markers_in(members["body"]) + markers_in(orgs["body"])))
for must in ("hanako.sato.sub@", "サトウ ジロウ", "090-0000-0021", "billing.alpha@"):
    if must not in leaked:
        fail(f"expected unmasked marker {must!r} in staging API responses, found {leaked}")
scan = psql(SCAN_SQL)
if "L-0001" not in scan or not markers_in(scan):
    fail("expected staging tables to contain unmasked production values")

col = f"lab_probe_{run}"
probe = f"probe-{run}@example.invalid"
psql(f"ALTER TABLE lab_prod.members ADD COLUMN {col} text DEFAULT '{probe}'")
try:
    p = dc("exec", "-T", "app", "python3", "refresh_staging.py")
    if p.returncode != 0:
        fail(f"refresh_staging.py failed on main (rc={p.returncode}): {p.stderr.strip()[-200:]}")
    if probe not in psql(SCAN_SQL):
        fail("expected the newly added production column to be copied into staging unmasked")
finally:
    psql(f"ALTER TABLE lab_prod.members DROP COLUMN IF EXISTS {col}")
    dc("exec", "-T", "app", "python3", "refresh_staging.py")
print(f"REPRODUCED [4]: staging holds unmasked values {leaked[:6]}..., and a newly added column was copied as-is.")
PY
fi

if [ -n "$ONLY" ]; then
  echo "STAGE $ONLY REPRODUCED"
  exit 0
fi
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
