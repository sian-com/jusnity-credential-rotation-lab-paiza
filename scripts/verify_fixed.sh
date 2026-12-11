#!/usr/bin/env bash
# 修正済みの構成（solution）で4つの層の修正を1層ずつ確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。どの層の修正を戻しても、その層の検査が落ちるように作ってある。
set -euo pipefail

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

cat > "$TMP_DIR/fixcheck.py" <<'PY'
from labcheck import body_json, expect_status, fail

AUTH_ERR = {"detail": "authentication_required"}


def header(res, name):
    return {k.lower(): v for k, v in (res.get("headers") or {}).items()}.get(name.lower(), "")


def expect_denied(res, label):
    expect_status(res, 401, label)
    if body_json(res, label) != AUTH_ERR:
        fail(f"{label}: unexpected 401 body {res['body'][:160]}")
    if not header(res, "WWW-Authenticate").startswith("Basic"):
        fail(f"{label}: 401 without a Basic WWW-Authenticate challenge")
    if "L-0001" in res["body"]:
        fail(f"{label}: staging data leaked in a denied response")


def expect_ok(res, label):
    expect_status(res, 200, label)
    if "no-store" not in header(res, "Cache-Control"):
        fail(f"{label}: missing Cache-Control: no-store")
PY

echo "=== [0] Waiting for the hardened staging app via the internal path (workstation -> gateway:8080/ready) ==="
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
        if body.get("service") == SERVICE_ID and body.get("variant") == "hardened-solution" and body.get("staging_members") == 5:
            print("ready: service=%s variant=hardened-solution staging_members=5" % SERVICE_ID)
            sys.exit(0)
    time.sleep(1)
fail(f"{SERVICE_ID} (hardened-solution) did not become ready via the internal path")
PY

echo "=== [1] Credential layer: no shared fixed string, expired/malformed rejected, rotation revokes the old password ==="
python3 - <<'PY'
import base64, os, sys
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import admin, body_json, fail, internal, psql, req
from fixcheck import expect_denied, expect_ok

run = os.environ["RUN_ID"]
b64 = lambda s: base64.b64encode(s.encode()).decode()

pos = internal([req("/whoami", "dev_alpha", "alpha-demo-pass"), req("/records/members", "dev_alpha", "alpha-demo-pass")])
expect_ok(pos[0], "dev_alpha /whoami (positive control)")
if body_json(pos[0], "whoami") != {"username": "dev_alpha"}:
    fail(f"unexpected whoami body {pos[0]['body']}")
expect_ok(pos[1], "dev_alpha /records/members (positive control)")
if body_json(pos[1], "members").get("count") != 5:
    fail("dev_alpha did not get the 5 staging members")

negatives = [
    ("shared fixed string /whoami", req("/whoami", "lab_stage", "stage-fixed-2013")),
    ("shared fixed string /records/members", req("/records/members", "lab_stage", "stage-fixed-2013")),
    ("shared fixed string /records/org-contacts", req("/records/org-contacts", "lab_stage", "stage-fixed-2013")),
    ("expired legacy_dave", req("/records/members", "legacy_dave", "dave-demo-pass")),
    ("wrong password", req("/records/members", "dev_alpha", "alpha-demo-pass-x")),
    ("username case changed", req("/records/members", "DEV_ALPHA", "alpha-demo-pass")),
    ("empty password", req("/records/members", raw_auth="Basic " + b64("dev_alpha:"))),
    ("no colon", req("/records/members", raw_auth="Basic " + b64("dev_alpha"))),
    ("empty username", req("/records/members", raw_auth="Basic " + b64(":alpha-demo-pass"))),
    ("not base64", req("/records/members", raw_auth="Basic !!!not-base64")),
    ("scheme only", req("/records/members", raw_auth="Basic")),
    ("bearer scheme", req("/records/members", raw_auth="Bearer alpha-demo-pass")),
    ("no Authorization header", req("/records/members")),
]
for (label, _), res in zip(negatives, internal([r for _, r in negatives])):
    expect_denied(res, label)

first = admin("onboard", f"S-RT-{run}", f"rt_{run}")
(r1,) = internal([req("/whoami", f"rt_{run}", first["password"])])
expect_ok(r1, "fresh credential before rotate")
second = admin("rotate", f"rt_{run}")
if second.get("revoked_credentials") != 1:
    fail(f"rotate should revoke exactly 1 old credential, got {second}")
old, new = internal([req("/whoami", f"rt_{run}", first["password"]), req("/whoami", f"rt_{run}", second["password"])])
expect_denied(old, "old password after rotate")
expect_ok(new, "new password after rotate")
third = admin("rotate", f"rt_{run}")
old2, new2 = internal([req("/whoami", f"rt_{run}", second["password"]), req("/whoami", f"rt_{run}", third["password"])])
expect_denied(old2, "second-generation password after another rotate")
expect_ok(new2, "third-generation password")
live = psql(f"SELECT count(*) FROM lab_access.credentials WHERE username = 'rt_{run}' AND revoked_at IS NULL")
if live != "1":
    fail(f"expected exactly 1 unrevoked credential for rt_{run}, got {live}")
print(f"PASS [1]: positive control 200; {len(negatives)} shared/expired/malformed attempts -> 401; rotate revoked old passwords (2 generations).")
PY

echo "=== [2] Offboarding layer: departed staff are rejected, offboard revokes immediately, others keep access ==="
python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import admin, dc, fail, internal, psql, req
from fixcheck import expect_denied, expect_ok

run = os.environ["RUN_ID"]
# 退職済み former_charlie の認証情報は「失効なし・期限内」のまま残してある。拒否の理由が在籍確認であることを確かめる前提
cond = psql(
    "SELECT count(*) FROM lab_access.credentials c JOIN lab_access.staff s USING (staff_id) "
    "WHERE c.username = 'former_charlie' AND c.revoked_at IS NULL AND c.expires_at > now() AND s.status = 'departed'"
)
if cond != "1":
    fail(f"precondition: former_charlie should be departed with an unrevoked, unexpired credential (got {cond})")
c1, c2 = internal([req("/whoami", "former_charlie", "charlie-demo-pass"), req("/records/members", "former_charlie", "charlie-demo-pass")])
expect_denied(c1, "departed former_charlie /whoami")
expect_denied(c2, "departed former_charlie /records/members")

cred = admin("onboard", f"S-OF-{run}", f"of_{run}")
(before,) = internal([req("/whoami", f"of_{run}", cred["password"])])
expect_ok(before, "fresh staff before offboard")
out = admin("offboard", f"S-OF-{run}")
if out.get("status") != "departed" or out.get("revoked_credentials") != 1:
    fail(f"offboard should report departed and 1 revoked credential, got {out}")
after, bravo = internal([req("/whoami", f"of_{run}", cred["password"]), req("/whoami", "dev_bravo", "bravo-demo-pass")])
expect_denied(after, "credential right after offboard")
expect_ok(bravo, "active dev_bravo after someone else's offboard")
state = psql(
    "SELECT s.status || ':' || count(c.cred_id) FILTER (WHERE c.revoked_at IS NULL) "
    f"FROM lab_access.staff s JOIN lab_access.credentials c USING (staff_id) WHERE s.staff_code = 'S-OF-{run}' GROUP BY s.status"
)
if state != "departed:0":
    fail(f"expected departed staff with 0 unrevoked credentials, got {state!r}")
p = dc("exec", "-T", "app", "python3", "lab_admin.py", "offboard", f"S-NOPE-{run}")
if p.returncode != 2:
    fail(f"offboard of an unknown staff_code should exit 2, got {p.returncode}")
print("PASS [2]: former_charlie -> 401 (status check), offboard revoked 1 credential and the next request -> 401, dev_bravo -> 200, unknown staff -> exit 2.")
PY

echo "=== [3] Network layer: no host-side entrance; every service sits only on an internal network ==="
python3 - <<'PY'
import json, os, socket, subprocess, sys
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import dc, fail, internal, req
from fixcheck import expect_ok

port = int(os.environ["PORT"])
try:
    socket.create_connection(("127.0.0.1", port), timeout=3).close()
    fail(f"something is listening on 127.0.0.1:{port}; the host-side entrance must be closed")
except ConnectionRefusedError:
    pass
except OSError as exc:
    fail(f"127.0.0.1:{port} did not refuse the connection cleanly: {exc}")

def inspect(fmt, target):
    p = subprocess.run(["docker", "inspect", "-f", fmt, target], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        fail(f"docker inspect {target} failed: {p.stderr.strip()[-200:]}")
    return p.stdout.strip()

checked = []
for svc in ("db", "app", "gateway", "workstation"):
    cid = dc("ps", "-q", svc).stdout.strip()
    if not cid:
        fail(f"service {svc} is not running")
    ports = json.loads(inspect("{{json .NetworkSettings.Ports}}", cid)) or {}
    if any(v for v in ports.values()):
        fail(f"{svc} publishes host ports: {ports}")
    nets = json.loads(inspect("{{json .NetworkSettings.Networks}}", cid)) or {}
    if not nets:
        fail(f"{svc} has no network")
    for net in nets:
        if inspect("{{.Internal}}", net) != "true":
            fail(f"{svc} is attached to non-internal network {net}")
    checked.append(f"{svc}:{','.join(sorted(nets))}")

(ok,) = internal([req("/records/members", "dev_bravo", "bravo-demo-pass")])
expect_ok(ok, "internal path (workstation -> gateway:8080) positive control")
print(f"PASS [3]: 127.0.0.1:{port} refused; no published ports; internal-only networks {checked}; internal path -> 200.")
PY

echo "=== [4] Test-data layer: no production PII in staging, fields kept, unclassified columns fail closed ==="
python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import SCAN_SQL, body_json, dc, fail, internal, markers_in, psql, req
from fixcheck import expect_ok

run = os.environ["RUN_ID"]

def check_api(label):
    members, orgs = internal([
        req("/records/members", "dev_alpha", "alpha-demo-pass"),
        req("/records/org-contacts", "dev_alpha", "alpha-demo-pass"),
    ])
    expect_ok(members, f"{label} staging members")
    expect_ok(orgs, f"{label} staging org contacts")
    leaked = markers_in(members["body"]) + markers_in(orgs["body"])
    if leaked:
        fail(f"{label}: production PII in staging API responses: {leaked}")
    m, o = body_json(members, "members"), body_json(orgs, "orgs")
    items = m.get("items") or []
    if m.get("count") != 5 or [x.get("user_code") for x in items] != ["L-0001", "L-0002", "L-0003", "L-0004", "L-0005"]:
        fail(f"{label}: staging members lost rows or codes: {m.get('count')}")
    if [x.get("skill_score") for x in items] != [72, 88, 65, 91, 54]:
        fail(f"{label}: skill_score values were not kept")
    for x in items:
        mid = x.get("member_id")
        if x.get("nickname") != f"nick_lab{mid:02d}" or x.get("full_name") != f"会員{mid:04d}":
            fail(f"{label}: member {mid} nickname/full_name not as expected")
        if x.get("password_hash") != "(masked)" or x.get("main_email") != f"member{mid:04d}@example.invalid":
            fail(f"{label}: member {mid} password_hash/main_email not masked")
        if x.get("sub_email") not in (None, f"member{mid:04d}.sub@example.invalid"):
            fail(f"{label}: member {mid} sub_email not masked")
        if x.get("phone") != "090-0000-0000" or x.get("address") != "東京都サンプル区（マスク済み）":
            fail(f"{label}: member {mid} phone/address not masked")
    if sum(1 for x in items if x.get("sub_email")) != 2:
        fail(f"{label}: masked sub_email should stay present for the 2 members who had one")
    org_items = o.get("items") or []
    if [x.get("org_name") for x in org_items] != ["サンプル商事（架空）", "デモ工業（架空）"]:
        fail(f"{label}: org_name values were not kept")
    for x in org_items:
        if x.get("contact_name_kana") != "マスク済み" or x.get("contact_mobile") != "090-0000-0000" \
                or x.get("billing_email") != f"billing{x.get('org_id'):02d}@example.invalid":
            fail(f"{label}: org {x.get('org_id')} contact fields not masked")

def check_db(label, extra=()):
    scan = psql(SCAN_SQL)
    if "L-0001" not in scan or "ORG-01" not in scan:
        fail(f"{label}: positive control failed (staging rows not visible to the scan)")
    leaked = markers_in(scan) + [e for e in extra if e in scan]
    if leaked:
        fail(f"{label}: production values found in non-production tables: {leaked}")

if psql("SELECT count(*) FROM lab_prod.members WHERE full_name = '山田 太郎' AND sub_email IS NULL") != "1" \
        or psql("SELECT count(*) FROM lab_prod.org_contacts WHERE contact_mobile = '090-0000-0021'") != "1":
    fail("precondition: lab_prod should still hold the original (fictional) values")
check_api("initial")
check_db("initial")

col = f"lab_probe_{run}"
probe = f"probe-{run}@example.invalid"
psql(f"ALTER TABLE lab_prod.members ADD COLUMN {col} text DEFAULT '{probe}'")
try:
    p = dc("exec", "-T", "app", "python3", "refresh_staging.py")
    if p.returncode != 3 or "unclassified" not in p.stderr:
        fail(f"refresh with an unclassified column should exit 3 (fail closed), got rc={p.returncode} stderr={p.stderr.strip()[-200:]}")
    check_db("after refused refresh", extra=(probe,))
    check_api("after refused refresh")
finally:
    psql(f"ALTER TABLE lab_prod.members DROP COLUMN IF EXISTS {col}")
p = dc("exec", "-T", "app", "python3", "refresh_staging.py")
if p.returncode != 0:
    fail(f"refresh after removing the probe column should succeed, got rc={p.returncode}: {p.stderr.strip()[-200:]}")
check_api("after clean refresh")
check_db("after clean refresh")
print("PASS [4]: 0 production PII markers in staging API/DB, codes/scores/org names kept, unclassified column -> refresh exit 3 with staging unchanged.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
