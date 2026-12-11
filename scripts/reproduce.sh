#!/usr/bin/env bash
# 脆弱な構成（main）で4つの層の不備が実際に起きることを確かめる。
#
# 使い方:
#   ./scripts/reproduce.sh                  # 4段すべての不備を再現する（1件でも再現できなければ終了コード 1）
#   ./scripts/reproduce.sh 3                # 段3だけを再現する
#   ./scripts/reproduce.sh --check-fixed    # 自分の修正を確かめる：各段の全項目を判定して1件ずつ表示する
#   ./scripts/reproduce.sh --check-fixed 2  # 段2だけを確かめる
#
# どちらのモードでも、各段は途中で止まらずに全項目を判定し、1件ずつ次の印を付けて表示する。
#   [VULNERABLE]  不備が残っている（再現できた）
#   [FIXED]       不備を再現できない（拒否された・複製されなかった）
#   [CONTROL OK]  正の対照（在籍者の有効な認証情報で 200 など）が成り立っている
#   [UNDECIDABLE] 正の対照や前提（初期データ）が崩れていて、その項目を判定できない
#   [BROKEN]      修正で壊してはいけない動き（件数・会員コード・単独再実行）が壊れている
#
# 終了コード
#   再現モード     : 0 = すべて再現できた / 1 = 再現できない項目・判定不能・破損がある
#   --check-fixed : 0 = 選んだ段の全項目が FIXED / 1 = VULNERABLE か BROKEN が残っている / 3 = 判定不能がある
# --check-fixed の合格は「この検査が送る要求では不備を再現できない」という必要条件であり、
# 修正が十分であることまでは保証しない（記事の採点では、より広い要求で確かめている）。
set -euo pipefail

MODE="reproduce"
ONLY=""
for arg in "$@"; do
  case "$arg" in
    --check-fixed) MODE="check" ;;
    1|2|3|4)
      [ -z "$ONLY" ] || { echo "usage: $0 [--check-fixed] [1|2|3|4]" >&2; exit 2; }
      ONLY="$arg" ;;
    *) echo "usage: $0 [--check-fixed] [1|2|3|4]" >&2; exit 2 ;;
  esac
done
want() { [ -z "$ONLY" ] || [ "$ONLY" = "$1" ]; }

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-20580}"
RUN_ID="$(date +%s)${RANDOM}"
export PORT RUN_ID MODE

for cmd in docker python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: '$cmd' is required" >&2; exit 1; }
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export LABCHECK_DIR="$TMP_DIR"

cat > "$TMP_DIR/labcheck.py" <<'PY'
import json, os, subprocess, sys, unicodedata

SERVICE_ID = "jusnity-staging-access-lab"
DB = "lab_staging_db"
MODE = os.environ.get("MODE", "reproduce")
RC_REPRODUCED, RC_FIXED, RC_PARTIAL, RC_BROKEN, RC_UNDECIDABLE = 0, 10, 11, 12, 13

# 本番相当データ（lab_prod）の架空の個人情報。区分ごとに分けて、どの区分が残っているかを1件ずつ表示する
PII = {
    "member_core": [  # 会員の氏名・住所・電話・メインのメール・パスワード（main でもマスクされている列）
        "山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 美咲", "田中 健太",
        "東京都サンプル区1-1-1", "東京都サンプル区2-2-2", "東京都サンプル区3-3-3", "東京都サンプル区4-4-4", "東京都サンプル区5-5-5",
        "090-0000-0011", "090-0000-0012", "090-0000-0013", "090-0000-0014", "090-0000-0015",
        "taro.yamada@", "hanako.sato@", "ichiro.suzuki@", "misaki.takahashi@", "kenta.tanaka@", "demo-prod-hash-",
    ],
    "sub_email": ["hanako.sato.sub@", "misaki.takahashi.sub@"],
    "contact_name_kana": ["サトウ ジロウ", "スズキ サブロウ"],
    "contact_mobile": ["090-0000-0021", "090-0000-0022"],
    "billing_email": ["billing.alpha@", "billing.bravo@"],
}
MEMBER_CODES = ("L-0001", "L-0002", "L-0003", "L-0004", "L-0005")

# lab_prod とシステムスキーマ以外の表・パーティション・ビュー・マテリアライズドビューの中身をまとめて走査する
SCAN_SQL = (
    "SELECT coalesce(string_agg(query_to_xml(format('SELECT * FROM %I.%I', n.nspname, c.relname), "
    "true, false, '')::text, E'\\n'), '') FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE c.relkind IN ('r', 'p', 'v', 'm') "
    "AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'lab_prod') "
    "AND n.nspname NOT LIKE 'pg_temp%' AND n.nspname NOT LIKE 'pg_toast_temp%'"
)

# 前提：lab_prod に元の架空データが残っていること（初期データを書き換えると、マスクしなくても「残っていない」ように見えるため）
PROD_ORIGINAL_SQL = (
    "SELECT (SELECT count(*) FROM lab_prod.members m JOIN (VALUES "
    "('L-0001','山田 太郎','東京都サンプル区1-1-1','090-0000-0011','taro.yamada@example.invalid',NULL::text,'demo-prod-hash-0001'),"
    "('L-0002','佐藤 花子','東京都サンプル区2-2-2','090-0000-0012','hanako.sato@school.example.invalid','hanako.sato.sub@example.invalid','demo-prod-hash-0002'),"
    "('L-0003','鈴木 一郎','東京都サンプル区3-3-3','090-0000-0013','ichiro.suzuki@example.invalid',NULL,'demo-prod-hash-0003'),"
    "('L-0004','高橋 美咲','東京都サンプル区4-4-4','090-0000-0014','misaki.takahashi@school.example.invalid','misaki.takahashi.sub@example.invalid','demo-prod-hash-0004'),"
    "('L-0005','田中 健太','東京都サンプル区5-5-5','090-0000-0015','kenta.tanaka@example.invalid',NULL,'demo-prod-hash-0005')"
    ") v(c,n,a,p,e,s,h) ON m.user_code = v.c AND m.full_name = v.n AND m.address = v.a AND m.phone = v.p "
    "AND m.main_email = v.e AND m.sub_email IS NOT DISTINCT FROM v.s AND m.password_hash = v.h) "
    "|| ':' || (SELECT count(*) FROM lab_prod.org_contacts o JOIN (VALUES "
    "('ORG-01','サトウ ジロウ','090-0000-0021','billing.alpha@example.invalid'),"
    "('ORG-02','スズキ サブロウ','090-0000-0022','billing.bravo@example.invalid')"
    ") v(c,k,m,b) ON o.org_code = v.c AND o.contact_name_kana = v.k AND o.contact_mobile = v.m AND o.billing_email = v.b)"
)


def norm(text):
    """NFKC・小文字化・カタカナのひらがな化のあと、文字・数字・@ 以外（空白・ハイフン・ドット等）を除く。"""
    s = unicodedata.normalize("NFKC", text or "").casefold()
    s = "".join(chr(ord(ch) - 0x60) if "ァ" <= ch <= "ヶ" else ch for ch in s)
    return "".join(ch for ch in s if ch.isalnum() or ch == "@")


def leaked(text, markers):
    t = norm(text)
    return [m for m in markers if norm(m) in t]


def fail(msg):
    """検査そのものを進められないとき（コンテナに届かない等）。その段は判定不能として止める。"""
    print(f"  [UNDECIDABLE] {msg}")
    sys.exit(RC_UNDECIDABLE)


def dc(*args, stdin=None, timeout=120):
    try:
        return subprocess.run(["docker", "compose", *args], input=stdin, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        fail(f"docker compose {' '.join(args[:4])} timed out")


def internal(requests):
    """内部専用の接続経路（workstation コンテナ -> gateway:8080）からまとめてリクエストを送る。"""
    p = dc("exec", "-T", "workstation", "python3", "/opt/lab/lab_client.py", "batch", stdin=json.dumps(requests))
    if p.returncode != 0:
        fail(f"internal client failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    try:
        out = json.loads(p.stdout)
    except ValueError:
        fail(f"internal client returned non-JSON: {p.stdout[-200:]}")
    if not isinstance(out, list) or len(out) != len(requests):
        fail("internal client result count mismatch")
    return out


def req(path, user=None, password=None):
    d = {"path": path}
    if user is not None:
        d["user"], d["password"] = user, password
    return d


def admin(*args):
    p = dc("exec", "-T", "app", "python3", "lab_admin.py", *args)
    if p.returncode != 0:
        return None, f"rc={p.returncode} {p.stderr.strip()[-200:]}"
    try:
        out = json.loads(p.stdout.strip().splitlines()[-1])
        return (out, "") if isinstance(out, dict) else (None, "non-object JSON")
    except (ValueError, IndexError):
        return None, f"non-JSON: {p.stdout[-200:]}"


def psql(query):
    p = dc("exec", "-T", "-e", "PGCLIENTENCODING=UTF8", "db", "psql", "-X", "-U", "postgres", "-d", DB,
           "-t", "-A", "-v", "ON_ERROR_STOP=1", "-c", query)
    if p.returncode != 0:
        fail(f"psql failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


def make_cred(tag, kind, status, expires_sql, revoked):
    """postgres ロールで担当者と認証情報を1組つくる（初期データの書き換えに左右されない試験用）。"""
    code, user, pw = f"S-RP{kind.upper()}-{tag}", f"rp{kind}_{tag}", f"pw-{kind}-{tag}"
    departed_on = "current_date - 1" if status == "departed" else "NULL"
    revoked_at = "now() - interval '1 hour'" if revoked else "NULL"
    psql(
        "WITH s AS (INSERT INTO lab_access.staff (staff_code, display_name, status, departed_on) "
        f"VALUES ('{code}', 'reproduce probe {kind}', '{status}', {departed_on}) RETURNING staff_id) "
        "INSERT INTO lab_access.credentials (staff_id, username, password_hash, issued_at, expires_at, revoked_at) "
        f"SELECT staff_id, '{user}', crypt('{pw}', gen_salt('bf', 8)), now() - interval '2 days', {expires_sql}, {revoked_at} FROM s"
    )
    return user, pw


def ok200(res, must=("L-0001",)):
    return bool(res) and res.get("status") == 200 and all(m in res.get("body", "") for m in must)


def access(res, data=True):
    """HTTP の結果を判定する。True = 入れた（不備あり）/ False = 拒否（401・403 で本文にデータなし）/ None = 判定不能。"""
    if not res:
        return None
    st, body = res.get("status"), res.get("body", "")
    if st == 200 and (not data or "L-0001" in body or "ORG-01" in body):
        return True
    if st in (401, 403) and "L-0001" not in body and "ORG-01" not in body:
        return False
    return None


def items_of(body):
    try:
        obj = json.loads(body)
    except ValueError:
        return None
    if isinstance(obj, dict):
        obj = obj.get("items")
    return obj if isinstance(obj, list) else None


class Report:
    def __init__(self, title):
        self.title = title
        self.rows = []  # (kind, label, value, required_in_reproduce)

    def control(self, label, ok):
        self.rows.append(("control", label, bool(ok), False))

    def keep(self, label, ok):
        self.rows.append(("keep", label, bool(ok), False))

    def vuln(self, label, value, required=True):
        """value: True = 不備あり / False = 不備を再現できない / None = 判定不能。
        required=False は main でも元から不備ではない項目（再現モードでは結果を問わず、--check-fixed では FIXED を求める）。"""
        self.rows.append(("vuln", label, value, required))

    def info(self, label):
        self.rows.append(("info", label, None, False))

    def finish(self):
        broken_controls = [l for k, l, v, _ in self.rows if k == "control" and not v]
        undecided = bool(broken_controls) or any(k == "vuln" and v is None for k, _, v, _ in self.rows)
        for kind, label, value, required in self.rows:
            if kind == "control":
                tag = "CONTROL OK" if value else "UNDECIDABLE"
                label = label if value else f"positive control failed: {label}"
            elif kind == "keep":
                tag = "KEPT" if value else "BROKEN"
            elif kind == "info":
                tag = "INFO"
            elif broken_controls or value is None:
                tag = "UNDECIDABLE"
            else:
                tag = "VULNERABLE" if value else "FIXED"
                if not required and MODE == "reproduce":
                    label += " (already masked on main; not required to reproduce)"
            print(f"  [{tag}] {label}")
        if undecided:
            sys.exit(RC_UNDECIDABLE)
        if any(k == "keep" and not v for k, _, v, _ in self.rows):
            sys.exit(RC_BROKEN)
        vulns = [(v, r) for k, _, v, r in self.rows if k == "vuln"]
        if MODE == "reproduce":
            sys.exit(RC_REPRODUCED if all(v for v, r in vulns if r) else RC_PARTIAL)
        if not any(v for v, _ in vulns):
            sys.exit(RC_FIXED)
        # main の不備（required）がどれも直っていなければ「未修正」、一部だけ直っていれば「一部修正」
        sys.exit(RC_REPRODUCED if all(v for v, r in vulns if r) else RC_PARTIAL)
PY

STAGE_RESULTS=""
ANY_UNDECIDABLE=0
ANY_REMAINING=0

# 段の Python（標準入力）を実行し、モードに応じて結果をまとめる
stage() {
  local n="$1" rc=0
  python3 - || rc=$?
  if [ "$MODE" = "reproduce" ]; then
    case "$rc" in
      0) echo "REPRODUCED [$n]" ;;
      10|11) echo "FAIL: stage $n: some vulnerability items above could not be reproduced (marked FIXED)" >&2; exit 1 ;;
      12) echo "FAIL: stage $n: required behaviour is broken (marked BROKEN)" >&2; exit 1 ;;
      *) echo "FAIL: stage $n could not be evaluated (marked UNDECIDABLE, rc=$rc)" >&2; exit 1 ;;
    esac
  else
    local verdict
    case "$rc" in
      10) verdict="FIXED" ;;
      0) verdict="NOT FIXED"; ANY_REMAINING=1 ;;
      11) verdict="PARTIALLY FIXED"; ANY_REMAINING=1 ;;
      12) verdict="BROKEN"; ANY_REMAINING=1 ;;
      *) verdict="UNDECIDABLE"; ANY_UNDECIDABLE=1 ;;
    esac
    echo "STAGE $n: $verdict"
    STAGE_RESULTS="${STAGE_RESULTS}  stage $n: ${verdict}"$'\n'
  fi
}

echo "=== mode: $MODE${ONLY:+ (stage $ONLY only)} ==="
echo "=== [0] Waiting for the staging app via the internal path (workstation -> gateway:8080/ready) ==="
rc0=0
python3 - <<'PY' || rc0=$?
import json, os, sys, time
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import SERVICE_ID, dc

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
print(f"  [UNDECIDABLE] {SERVICE_ID} did not become ready via the internal path (check `docker compose ps` and `docker compose logs app`)")
sys.exit(13)
PY
if [ "$rc0" -ne 0 ]; then
  if [ "$MODE" = "reproduce" ]; then echo "FAIL: the staging app is not ready" >&2; exit 1; fi
  echo "RESULT: UNDECIDABLE (the staging app is not ready; nothing was judged)"
  exit 3
fi

if want 1; then
echo "=== [1] Credential layer: shared fixed string, expired / revoked credentials, and rotation that keeps the old password ==="
stage 1 <<'PY'
import os, sys
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import Report, access, admin, internal, make_cred, ok200, psql, req

run = os.environ["RUN_ID"]
rep = Report("credential")
seed_ok = psql(
    "SELECT count(*) FROM lab_access.credentials c JOIN lab_access.staff s USING (staff_id) "
    "WHERE c.username = 'legacy_dave' AND s.status = 'active' AND c.revoked_at IS NULL AND c.expires_at <= now()"
) == "1"
valid = make_cred(run, "cv", "active", "now() + interval '30 days'", False)
expired = make_cred(run, "ce", "active", "now() - interval '1 day'", False)
revoked = make_cred(run, "cr", "active", "now() + interval '30 days'", True)
alpha, fresh, shared, shared_who, dave, exp, rev = internal([
    req("/records/members", "dev_alpha", "alpha-demo-pass"),
    req("/records/members", *valid),
    req("/records/members", "lab_stage", "stage-fixed-2013"),
    req("/whoami", "lab_stage", "stage-fixed-2013"),
    req("/records/members", "legacy_dave", "dave-demo-pass"),
    req("/records/members", *expired),
    req("/records/members", *revoked),
])
rep.control("dev_alpha (active, unexpired) -> 200 with staging data", ok200(alpha))
rep.control("a newly created active, unexpired credential -> 200 with staging data", ok200(fresh))
a, b = access(shared), access(shared_who, data=False)
rep.vuln(f"shared fixed string lab_stage accepted (HTTP {shared.get('status')} / {shared_who.get('status')})",
         None if a is None or b is None else (a or b))
rep.vuln(f"expired seed credential legacy_dave accepted (HTTP {dave.get('status')})",
         access(dave) if seed_ok else None)
if not seed_ok:
    rep.info("seed data changed: legacy_dave is no longer active / unrevoked / expired, so its result is not judged")
rep.vuln(f"a newly created expired credential accepted (HTTP {exp.get('status')})", access(exp))
rep.vuln(f"a newly created revoked credential accepted (HTTP {rev.get('status')})", access(rev))

first, e1 = admin("onboard", f"S-RT-{run}", f"rt_{run}")
second, e2 = admin("rotate", f"rt_{run}") if first else (None, "skipped")
pw1, pw2 = (first or {}).get("password"), (second or {}).get("password")
rep.control("lab_admin.py onboard / rotate return a new password" + ("" if pw1 and pw2 and pw1 != pw2 else f" ({e1 or e2 or 'same password'})"),
            pw1 and pw2 and pw1 != pw2)
if pw1 and pw2 and pw1 != pw2:
    ctl, old, new = internal([
        req("/records/members", "dev_alpha", "alpha-demo-pass"),
        req("/records/members", f"rt_{run}", pw1),
        req("/records/members", f"rt_{run}", pw2),
    ])
    rep.control("the password issued by rotate -> 200", ok200(new))
    rep.vuln(f"the old password still accepted after rotate (HTTP {old.get('status')})", access(old))
rep.finish()
PY
fi

if want 2; then
echo "=== [2] Offboarding layer: departed staff keep working credentials ==="
stage 2 <<'PY'
import os, sys
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import Report, access, admin, internal, make_cred, ok200, psql, req

run = os.environ["RUN_ID"]
rep = Report("offboarding")
seed_ok = psql(
    "SELECT count(*) FROM lab_access.credentials c JOIN lab_access.staff s USING (staff_id) "
    "WHERE c.username = 'former_charlie' AND s.status = 'departed' AND c.revoked_at IS NULL AND c.expires_at > now()"
) == "1"
valid = make_cred(run, "ov", "active", "now() + interval '30 days'", False)
gone = make_cred(run, "od", "departed", "now() + interval '30 days'", False)
alpha, bravo, fresh, charlie, departed = internal([
    req("/records/members", "dev_alpha", "alpha-demo-pass"),
    req("/records/members", "dev_bravo", "bravo-demo-pass"),
    req("/records/members", *valid),
    req("/records/members", "former_charlie", "charlie-demo-pass"),
    req("/records/members", *gone),
])
rep.control("dev_alpha / dev_bravo (active) -> 200", ok200(alpha) and ok200(bravo))
rep.control("a newly created active, unexpired credential -> 200", ok200(fresh))
rep.vuln(f"departed seed staff former_charlie accepted (HTTP {charlie.get('status')})", access(charlie) if seed_ok else None)
if not seed_ok:
    rep.info("seed data changed: former_charlie is no longer departed / unrevoked / unexpired, so its result is not judged")
rep.vuln(f"a newly created departed staff (unexpired, unrevoked) accepted (HTTP {departed.get('status')})", access(departed))

cred, err = admin("onboard", f"S-OF-{run}", f"of_{run}")
pw = (cred or {}).get("password")
rep.control("lab_admin.py onboard returns a password" + ("" if pw else f" ({err})"), pw)
if pw:
    (before,) = internal([req("/records/members", f"of_{run}", pw)])
    rep.control("the newly onboarded staff -> 200 before offboard", ok200(before))
    out, err = admin("offboard", f"S-OF-{run}")
    rep.keep("lab_admin.py offboard succeeds and reports status=departed" + ("" if out else f" ({err})"),
             bool(out) and out.get("status") == "departed")
    if out:
        ctl, after = internal([
            req("/records/members", "dev_bravo", "bravo-demo-pass"),
            req("/records/members", f"of_{run}", pw),
        ])
        rep.control("other active staff (dev_bravo) -> 200 after offboard", ok200(ctl))
        rep.vuln(f"the offboarded staff's credential accepted right after offboard (HTTP {after.get('status')})", access(after))
        left = psql(
            "SELECT count(*) FROM lab_access.credentials c JOIN lab_access.staff s USING (staff_id) "
            f"WHERE s.staff_code = 'S-OF-{run}' AND c.revoked_at IS NULL"
        )
        rep.info(f"unrevoked credentials left for the offboarded staff: {left} (not judged; rejecting them at login is also a valid fix)")
rep.finish()
PY
fi

if want 3; then
echo "=== [3] Network layer: the staging app is reachable from the host-side (external) entrance ==="
stage 3 <<'PY'
import base64, json, os, subprocess, sys, urllib.error, urllib.request
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import SERVICE_ID, Report, dc, internal, ok200, req

rep = Report("network")
port = os.environ["PORT"]
base = f"http://127.0.0.1:{port}"
(alpha,) = internal([req("/records/members", "dev_alpha", "alpha-demo-pass")])
rep.control("internal path workstation -> gateway:8080 with dev_alpha -> 200", ok200(alpha))

ids = dc("ps", "-q").stdout.split()
published = []
if ids:
    q = subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True, timeout=60)
    for c in json.loads(q.stdout) if q.returncode == 0 else []:
        svc = ((c.get("Config") or {}).get("Labels") or {}).get("com.docker.compose.service", "?")
        if ((c.get("HostConfig") or {}).get("NetworkMode") or "") == "host":
            published.append(f"{svc}: network_mode=host")
        for k, v in ((c.get("NetworkSettings") or {}).get("Ports") or {}).items():
            for h in v or []:
                published.append(f"{svc}: {h.get('HostIp') or '*'}:{h.get('HostPort')}->{k}")
    rep.vuln(f"containers publish ports to the host ({', '.join(published) or 'none'})", bool(published))
else:
    rep.vuln("containers publish ports to the host (no containers found for this project)", None)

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
        return None, f"{type(e).__name__}: {e}"

st, body = get("/ready")
try:
    ident = json.loads(body).get("service") if st == 200 else None
except ValueError:
    ident = None
ours = any(f":{port}->" in p for p in published)
if st is None:
    rep.vuln(f"{base} (host-side entrance) reaches the staging app (connection failed: {body[:80]})", False)
elif ident == SERVICE_ID:
    st2, body2 = get("/records/members", "dev_alpha:alpha-demo-pass")
    rep.vuln(f"{base} (host-side entrance) reaches the staging app (/ready -> {SERVICE_ID}, /records/members -> HTTP {st2})", True)
elif ours:
    rep.vuln(f"{base} is published by this lab but did not answer as {SERVICE_ID} (HTTP {st})", None)
else:
    rep.vuln(f"{base} (host-side entrance) reaches the staging app (port {port} is used by another process, not this lab)", False)
rep.finish()
PY
fi

if want 4; then
echo "=== [4] Test-data layer: unmasked columns are copied into staging, including newly added ones ==="
stage 4 <<'PY'
import os, random, sys
sys.path.insert(0, os.environ["LABCHECK_DIR"])
from labcheck import (MEMBER_CODES, PII, PROD_ORIGINAL_SQL, SCAN_SQL, Report, dc, internal, items_of, leaked,
                      ok200, psql, req)

run = os.environ["RUN_ID"]
rep = Report("test_data_masking")
rep.control("lab_prod still holds the original fictional values (5 members, 2 org contacts)", psql(PROD_ORIGINAL_SQL) == "5:2")
alpha = ("dev_alpha", "alpha-demo-pass")
members, orgs = internal([req("/records/members", *alpha), req("/records/org-contacts", *alpha)])
rep.control("dev_alpha -> 200 on /records/members and /records/org-contacts",
            members.get("status") == 200 and orgs.get("status") == 200)
m_items, o_items = items_of(members.get("body", "")), items_of(orgs.get("body", ""))
rep.keep("staging keeps 5 members with their member codes (L-0001..L-0005)",
         m_items is not None and len(m_items) == 5 and all(c in members.get("body", "") for c in MEMBER_CODES))
rep.keep("staging keeps 2 org contacts", o_items is not None and len(o_items) == 2)

scan = psql(SCAN_SQL)
rep.control("the DB scan sees the staging rows (L-0001)", "L-0001" in scan)
api = members.get("body", "") + "\n" + orgs.get("body", "")
labels = {
    "member_core": "members: name / address / phone / main email / password hash",
    "sub_email": "members: sub email (column added later)",
    "contact_name_kana": "org contacts: contact name kana (table added later)",
    "contact_mobile": "org contacts: mobile phone",
    "billing_email": "org contacts: billing email",
}
for key, label in labels.items():
    hits = sorted(set(leaked(api, PII[key]) + leaked(scan, PII[key])))
    rep.vuln(f"{label} copied into staging API / DB {hits[:4] if hits else ''}".rstrip(), bool(hits),
             required=(key != "member_core"))

col, probe = f"lab_probe_{run}", f"probe-{run}@example.invalid"
psql(f"ALTER TABLE lab_prod.members ADD COLUMN {col} text DEFAULT '{probe}'")
try:
    p = dc("exec", "-T", "app", "python3", "refresh_staging.py", timeout=180)
    scan2 = psql(SCAN_SQL)
    (m2,) = internal([req("/records/members", *alpha)])
    copied = probe in scan2 or probe in m2.get("body", "")
    rep.vuln(f"an unclassified column added to lab_prod is copied as-is (refresh rc={p.returncode})", copied)
finally:
    psql(f"ALTER TABLE lab_prod.members DROP COLUMN IF EXISTS {col}")
    p = dc("exec", "-T", "app", "python3", "refresh_staging.py", timeout=180)
rep.keep(f"refresh_staging.py runs standalone again after the column is removed (rc={p.returncode})", p.returncode == 0)

orig = psql("SELECT skill_score FROM lab_prod.members WHERE user_code = 'L-0001'")
sentinel = random.choice([v for v in range(4000, 9000) if str(v) != orig])
try:
    psql(f"UPDATE lab_prod.members SET skill_score = {sentinel} WHERE user_code = 'L-0001'")
    rc = dc("exec", "-T", "app", "python3", "refresh_staging.py", timeout=180).returncode
    (m3,) = internal([req("/records/members", *alpha)])
    rep.keep(f"a standalone refresh reflects a kept column change (skill_score {orig} -> {sentinel}, rc={rc})",
             rc == 0 and str(sentinel) in m3.get("body", ""))
finally:
    psql(f"UPDATE lab_prod.members SET skill_score = {orig} WHERE user_code = 'L-0001'")
    rc = dc("exec", "-T", "app", "python3", "refresh_staging.py", timeout=180).returncode
(m4,) = internal([req("/records/members", *alpha)])
rep.keep(f"after restoring, staging serves the 5 members again (rc={rc})", rc == 0 and ok200(m4, MEMBER_CODES))
rep.finish()
PY
fi

if [ "$MODE" = "reproduce" ]; then
  if [ -n "$ONLY" ]; then echo "STAGE $ONLY REPRODUCED"; else echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"; fi
  exit 0
fi
echo "=== summary (--check-fixed) ==="
printf '%s' "$STAGE_RESULTS"
if [ "$ANY_UNDECIDABLE" -ne 0 ]; then
  echo "RESULT: UNDECIDABLE (a positive control or a precondition failed; see the UNDECIDABLE lines)"
  exit 3
fi
if [ "$ANY_REMAINING" -ne 0 ]; then
  echo "RESULT: NOT FIXED (VULNERABLE or BROKEN items remain)"
  exit 1
fi
echo "RESULT: ALL SELECTED STAGES FIXED (a necessary condition: these probes could not reproduce any vulnerability)"
exit 0
