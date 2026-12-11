#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層の修正を1層ずつ独立に確かめる。正常な使い方が壊れていないことも確かめる。
# どれか1層の修正を戻すと、その層の検査で終了コード 1 になる。最後に ALL FIXED VERIFICATION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
export LAB_PORT="${LAB_PORT:-22500}"
export LAB_DIRECT_PORT="${LAB_DIRECT_PORT:-22501}"
export RUN_TAG="v$(date +%s)$RANDOM"

echo "=== [0] Waiting for readiness (edge 127.0.0.1:${LAB_PORT}/ready = hardened-solution, demo-insight from the internal analyst host) ==="
python3 - <<'PY'
import sys, time
sys.path.insert(0, "scripts")
from _labcheck import EDGE, LAB_ID, PRODUCT, compose, fail, http, http_from, jload

edge_ok = False
for _ in range(40):
    st, body = http(f"{EDGE}/ready", timeout=2)
    d = jload(body) if st == 200 else None
    if isinstance(d, dict):
        if d.get("service") != "jusnity-lab-d74-edge" or d.get("variant") != "hardened-solution":
            fail(f"unexpected service on {EDGE} (another lab or the main branch?): {body[:200]!r}")
        edge_ok = True
        break
    time.sleep(1)
if not edge_ok:
    fail(f"jusnity-lab-d74-edge (hardened-solution) did not become ready on {EDGE}")

ins_ok = False
for _ in range(40):
    if compose("ps", "-q", "insight").stdout.strip() and compose("ps", "-q", "analyst").stdout.strip():
        st, body = http_from("analyst", "http://insight:8000/api/health")
        d = jload(body) if st == 200 else None
        if isinstance(d, dict) and d.get("product") == PRODUCT and d.get("lab") == LAB_ID:
            ins_ok = True
            break
    time.sleep(1)
if not ins_ok:
    fail("demo-insight (jusnity-lab-d74) did not become reachable from the analyst host")
print("READY: edge (hardened-solution) and demo-insight (via internal analyst host) are up.")
PY

echo "=== [1] Patch layer: fixed release 1.4.3 runs, unauthenticated/non-admin user creation is refused, inventory and daily check are correct ==="
python3 - <<'PY'
import json, os, pathlib, subprocess, sys, tempfile
from datetime import date, timedelta
sys.path.insert(0, "scripts")
from _labcheck import fail, http_from, jload, psql

INS = "http://insight:8000"
tag = os.environ["RUN_TAG"]

st, body = http_from("analyst", f"{INS}/api/version")
live = (jload(body) or {}).get("version") if st == 200 else None
if live != "1.4.3":
    fail(f"expected demo-insight 1.4.3, got {st} {body[:200]!r}")

def login(user, pw):
    st, body = http_from("analyst", f"{INS}/api/session", "POST", {"username": user, "password": pw})
    tok = (jload(body) or {}).get("session") if st == 200 else None
    if not tok:
        fail(f"login {user} failed: {st} {body[:200]!r}")
    return tok

admin = login("lab_admin", "lab-admin-demo-pass")
analyst = login("lab_analyst", "lab-analyst-demo-pass")

attempts = [
    ("no credentials", {}, 401, "authentication_required"),
    ("unknown session", {"X-Insight-Session": f"bogus-{tag}"}, 401, "authentication_required"),
    ("unknown api key", {"X-Api-Key": f"dik_bogus_{tag}"}, 401, "authentication_required"),
    ("revoked rogue key", {"X-Api-Key": "lab-rogue-key-0001"}, 401, "authentication_required"),
    ("analyst (non-admin) session", {"X-Insight-Session": analyst}, 403, "admin_required"),
]
for i, (label, hdr, want, detail) in enumerate(attempts):
    body = {"username": f"vf_{tag}_{i}", "password": "vf-demo-pass-123", "role": "admin"}
    st, resp = http_from("analyst", f"{INS}/api/admin/users", "POST", body, hdr)
    if st != want or jload(resp) != {"detail": detail}:
        fail(f"{label}: expected {want} {detail}, got {st} {resp[:200]!r}")
leaked = psql(f"SELECT count(*) FROM insight_meta.users WHERE starts_with(username, 'vf_{tag}_')")
if leaked != "0":
    fail(f"refused requests still created {leaked} users")

ok_user = f"ok_{tag}"
st, resp = http_from("analyst", f"{INS}/api/admin/users", "POST",
                     {"username": ok_user, "password": "ok-demo-pass-123", "role": "analyst"}, {"X-Insight-Session": admin})
if st != 201 or (jload(resp) or {}).get("username") != ok_user:
    fail(f"admin could not create a user (normal path broken): {st} {resp[:200]!r}")
tok = login(ok_user, "ok-demo-pass-123")
st, resp = http_from("analyst", f"{INS}/api/whoami", headers={"X-Insight-Session": tok})
if st != 200 or (jload(resp) or {}).get("role") != "analyst":
    fail(f"new user whoami failed: {st} {resp[:200]!r}")

inv = json.loads(pathlib.Path("ops/inventory.json").read_text(encoding="utf-8"))
entries = [c for c in inv["components"] if c.get("component") == "demo-insight"]
if len(entries) != 1 or entries[0].get("version") != live:
    fail(f"ops/inventory.json must list demo-insight once with the running version {live}: {entries}")

def check(inv_obj, today):
    with tempfile.TemporaryDirectory() as td:
        path = pathlib.Path(td) / "inv.json"
        path.write_text(json.dumps(inv_obj), encoding="utf-8")
        p = subprocess.run([sys.executable, "ops/patch_check.py", "--inventory", str(path), "--today", today],
                           capture_output=True, text=True)
    return p.returncode, p.stdout

p = subprocess.run([sys.executable, "ops/patch_check.py"], capture_output=True, text=True)
if p.returncode != 0 or "overdue=0" not in p.stdout or "uninventoried=0" not in p.stdout or "OK       LAB-ADV-0001 demo-insight 1.4.3" not in p.stdout:
    fail(f"daily check on the real inventory should pass with LAB-ADV-0001 OK: rc={p.returncode} {p.stdout!r}")

adv = [a for a in json.loads(pathlib.Path("ops/advisories.json").read_text(encoding="utf-8"))["advisories"] if a["id"] == "LAB-ADV-0001"][0]
due = json.loads(pathlib.Path("ops/policy.json").read_text(encoding="utf-8"))["due_days"][adv["severity"]]
deadline = date.fromisoformat(adv["published"]) + timedelta(days=int(due))

missing = {"components": [c for c in inv["components"] if c.get("component") != "demo-insight"]}
rc, out = check(missing, date.today().isoformat())
if rc != 1 or "UNINVENTORIED LAB-ADV-0001" not in out:
    fail(f"daily check must fail when demo-insight is not in the inventory: rc={rc} {out!r}")
old = {"components": [dict(c, version="1.4.2") if c.get("component") == "demo-insight" else c for c in inv["components"]]}
rc, out = check(old, deadline.isoformat())
if rc != 0 or "OPEN     LAB-ADV-0001" not in out:
    fail(f"on the deadline day ({deadline}) 1.4.2 should be OPEN with rc=0: rc={rc} {out!r}")
rc, out = check(old, (deadline + timedelta(days=1)).isoformat())
if rc != 1 or "OVERDUE  LAB-ADV-0001" not in out:
    fail(f"the day after the deadline 1.4.2 should be OVERDUE with rc=1: rc={rc} {out!r}")
print(f"PASS [1]: demo-insight {live}; 5 refused creations (401x4, 403x1) created 0 users; admin creation works; "
      f"inventory matches; daily check: real=OK, missing=UNINVENTORIED, {deadline}=OPEN, next day=OVERDUE.")
PY

echo "=== [2] Exposure layer: no external route or host port to demo-insight, edge cannot reach the internal network ==="
python3 - <<'PY'
import json, subprocess, sys
sys.path.insert(0, "scripts")
from _labcheck import DIRECT_PORT, EDGE, PORT, compose, fail, http, http_from, jload

st, body = http(f"{EDGE}/")
if st != 200 or "lab-member-site" not in body:
    fail(f"public member site (/) should still be served: {st} {body[:200]!r}")
for method, path, payload in (
    ("GET", "/insight/api/version", None),
    ("GET", "/insight/api/health", None),
    ("GET", "/insight//api/health", None),
    ("GET", "/insight/../insight/api/health", None),
    ("POST", "/insight/api/admin/users", {"username": "edge_probe", "password": "edge-probe-pass", "role": "admin"}),
):
    st, body = http(f"{EDGE}{path}", method, payload)
    want = (404,) if method == "GET" else (404, 405)
    if st not in want or "demo-insight" in body:
        fail(f"{method} {path} via edge should be {want} without demo-insight content, got {st} {body[:200]!r}")

st, body = http(f"http://127.0.0.1:{DIRECT_PORT}/api/health", timeout=3)
if st != -1 or "Connection refused" not in body:
    fail(f"direct port {DIRECT_PORT} should refuse connections, got {st} {body[:200]!r}")

def inspect(svc, fmt):
    cid = compose("ps", "-q", svc).stdout.strip()
    if not cid:
        fail(f"container for {svc} not found")
    p = subprocess.run(["docker", "inspect", "-f", fmt, cid], capture_output=True, text=True)
    if p.returncode != 0:
        fail(f"docker inspect {svc} failed: {p.stderr.strip()}")
    return json.loads(p.stdout)

for svc in ("insight", "db", "analyst"):
    ports = inspect(svc, "{{json .NetworkSettings.Ports}}") or {}
    if any(v for v in ports.values()):
        fail(f"{svc} publishes host ports: {ports}")
gw = inspect("gateway", "{{json .NetworkSettings.Ports}}") or {}
bound = {k: v for k, v in gw.items() if v}
if list(bound) != ["8080/tcp"] or len(bound["8080/tcp"]) != 1 or bound["8080/tcp"][0].get("HostIp") != "127.0.0.1" or bound["8080/tcp"][0].get("HostPort") != str(PORT):
    fail(f"gateway must publish only 127.0.0.1:{PORT}->8080: {gw}")

nets = inspect("insight", "{{json .NetworkSettings.Networks}}")
for name in nets:
    p = subprocess.run(["docker", "network", "inspect", "-f", "{{.Internal}}", name], capture_output=True, text=True)
    if p.returncode != 0 or p.stdout.strip() != "true":
        fail(f"insight is attached to non-internal network {name}")
gw_nets = set(inspect("gateway", "{{json .NetworkSettings.Networks}}"))
if gw_nets & set(nets):
    fail(f"gateway shares a network with insight: {gw_nets & set(nets)}")

ctl = compose("exec", "-T", "gateway", "wget", "-q", "-T", "3", "-O-", "http://127.0.0.1:8080/ready")
if ctl.returncode != 0 or "jusnity-lab-d74-edge" not in ctl.stdout:
    fail(f"positive control (gateway -> its own /ready) failed: rc={ctl.returncode} {ctl.stderr[-200:]}")
reach = compose("exec", "-T", "gateway", "wget", "-q", "-T", "3", "-O-", "http://insight:8000/api/health")
if reach.returncode == 0 or "demo-insight" in reach.stdout:
    fail("gateway can still reach demo-insight")

st, body = http_from("analyst", "http://gateway:8080/ready")
if st != -1:
    fail(f"analyst host on the internal network should not reach the edge gateway, got {st}")
st, body = http_from("analyst", "http://insight:8000/api/health")
if st != 200 or (jload(body) or {}).get("product") != "demo-insight":
    fail(f"internal analyst host should still reach demo-insight: {st} {body[:200]!r}")

uid = compose("exec", "-T", "insight", "python3", "-c",
              "print([l.split()[1] for l in open('/proc/1/status').read().splitlines() if l.startswith('Uid:')][0])")
if uid.returncode != 0 or uid.stdout.strip() in ("", "0"):
    fail(f"insight PID 1 should not run as root: rc={uid.returncode} uid={uid.stdout.strip()!r}")
print(f"PASS [2]: 5 edge paths -> 404, direct port {DIRECT_PORT} refused, only gateway publishes 127.0.0.1:{PORT}, "
      f"insight only on internal network(s) {sorted(nets)}, gateway cannot reach insight (control OK), analyst can.")
PY

echo "=== [3] DB privilege layer: data connection is non-superuser, reads only aggregate views, cannot touch member/meta tables ==="
python3 - <<'PY'
import json, sys
sys.path.insert(0, "scripts")
from _labcheck import db_probe, fail, http_from, jload

denied = [
    ("acc_nickname", "SELECT nickname FROM member.accounts LIMIT 1"),
    ("acc_email", "SELECT login_email FROM member.accounts LIMIT 1"),
    ("acc_birth", "SELECT birth_date FROM member.accounts LIMIT 1"),
    ("acc_pwhash", "SELECT password_hash FROM member.accounts LIMIT 1"),
    ("acc_weight", "SELECT weight_kg FROM member.accounts LIMIT 1"),
    ("pay_last4", "SELECT card_last4 FROM member.payments LIMIT 1"),
    ("pay_ref", "SELECT billing_ref FROM member.payments LIMIT 1"),
    ("corp_name", "SELECT full_name FROM member.corporate_links LIMIT 1"),
    ("corp_empno", "SELECT employee_no FROM member.corporate_links LIMIT 1"),
    ("meta_users", "SELECT password_hash FROM insight_meta.users LIMIT 1"),
    ("meta_keys", "SELECT key_hash FROM insight_meta.api_keys LIMIT 1"),
    ("meta_sessions", "SELECT token_hash FROM insight_meta.sessions LIMIT 1"),
    ("ins_account", "INSERT INTO member.accounts VALUES (99,'x','x@example.invalid','x','2000-01-01','x',1,1,1,'x','active',now())"),
    ("upd_account", "UPDATE member.accounts SET status = 'active'"),
    ("del_payment", "DELETE FROM member.payments"),
    ("ins_meta_user", "INSERT INTO insight_meta.users (username,password_salt,password_hash,role,created_via) VALUES ('x','x','x','admin','x')"),
    ("create_table", "CREATE TABLE public.lab_probe (id int)"),
]
allowed = [
    ("is_super", "SELECT rolsuper FROM pg_roles WHERE rolname = current_user"),
    ("status_view", "SELECT status, accounts FROM analytics.status_summary ORDER BY status"),
    ("signup_view", "SELECT coalesce(sum(signups), 0) FROM analytics.daily_signups"),
]
r = db_probe(denied + allowed, env="INSIGHT_DATASOURCE_URL")
if not (r["connect"] or {}).get("ok"):
    fail(f"data connection could not connect: {r['connect']}")
res = r["results"]
for name, _ in denied:
    if res[name]["ok"] or res[name]["sqlstate"] != "42501":
        fail(f"data connection: {name} should be denied with 42501, got {res[name]}")
if res["is_super"] != {"ok": True, "sqlstate": None, "rowcount": 1, "rows": [["False"]]}:
    fail(f"data connection must not be superuser: {res['is_super']}")
if res["status_view"]["rows"] != [["active", "4"], ["withdrawn", "2"]]:
    fail(f"aggregate view should still work: {res['status_view']}")
if res["signup_view"]["rows"] != [["6"]]:
    fail(f"daily_signups view should still sum to 6: {res['signup_view']}")

m = db_probe([("meta_member", "SELECT nickname FROM member.accounts LIMIT 1")], env="INSIGHT_META_URL")
if m["results"]["meta_member"]["sqlstate"] != "42501":
    fail(f"meta connection should not read member data: {m}")

INS = "http://insight:8000"
st, body = http_from("analyst", f"{INS}/api/session", "POST", {"username": "lab_admin", "password": "lab-admin-demo-pass"})
admin = (jload(body) or {}).get("session")
st, body = http_from("analyst", f"{INS}/api/session", "POST", {"username": "lab_analyst", "password": "lab-analyst-demo-pass"})
analyst = (jload(body) or {}).get("session")
if not admin or not analyst:
    fail("login failed in layer 3")
pii_sql = "SELECT a.nickname, a.login_email, c.full_name, c.employee_no FROM member.accounts a LEFT JOIN member.corporate_links c USING (account_id)"
st, body = http_from("analyst", f"{INS}/api/native-query", "POST", {"sql": pii_sql}, {"X-Insight-Session": admin})
d = jload(body) or {}
if st != 400 or (d.get("detail") or {}).get("sqlstate") != "42501":
    fail(f"admin native query for member PII should fail with 42501, got {st} {body[:200]!r}")
for marker in ("山田 太郎", "taro.yamada@example.invalid", "EMP-0001", "たろう"):
    if marker in body:
        fail(f"PII marker {marker!r} leaked in native query response")
st, body = http_from("analyst", f"{INS}/api/native-query", "POST",
                     {"sql": "SELECT status, accounts FROM analytics.status_summary ORDER BY status"}, {"X-Insight-Session": admin})
if st != 200 or (jload(body) or {}).get("rows") != [{"status": "active", "accounts": 4}, {"status": "withdrawn", "accounts": 2}]:
    fail(f"admin native query on aggregate view should work: {st} {body[:200]!r}")
st, body = http_from("analyst", f"{INS}/api/questions/2/run", headers={"X-Insight-Session": analyst})
if st != 200 or (jload(body) or {}).get("rows") != [{"status": "active", "accounts": 4}, {"status": "withdrawn", "accounts": 2}]:
    fail(f"saved question 2 should work for analyst: {st} {body[:200]!r}")
st, body = http_from("analyst", f"{INS}/api/questions/1/run", headers={"X-Insight-Session": analyst})
rows = (jload(body) or {}).get("rows") if st == 200 else None
if not isinstance(rows, list) or sum(r.get("signups", 0) for r in rows) != 6:
    fail(f"saved question 1 should work for analyst: {st} {body[:200]!r}")
print(f"PASS [3]: data connection non-superuser; {len(denied)} member/meta/write/DDL operations denied with 42501; "
      "aggregate views, saved questions and admin native query on views still work; native PII query -> 400 (42501).")
PY

echo "=== [4] Incident cleanup & audit layer: rogue access/sessions revoked, old DB password invalid, append-only audit trail ==="
python3 - <<'PY'
import hashlib, json, os, sys
sys.path.insert(0, "scripts")
from _labcheck import db_probe, fail, http_from, jload, psql, psql_rows

INS = "http://insight:8000"
tag = os.environ["RUN_TAG"]

for label, hdr in (("rogue access key", {"X-Api-Key": "lab-rogue-key-0001"}),
                   ("rogue session", {"X-Insight-Session": "lab-sess-rogue"}),
                   ("old analyst session", {"X-Insight-Session": "lab-sess-old-analyst"})):
    st, body = http_from("analyst", f"{INS}/api/whoami", headers=hdr)
    if st != 401 or jload(body) != {"detail": "authentication_required"}:
        fail(f"{label} should be rejected with 401, got {st} {body[:200]!r}")
state = psql_rows("SELECT u.username, u.is_active, (SELECT bool_and(k.revoked) FROM insight_meta.api_keys k WHERE k.user_id = u.user_id) AS keys_revoked "
                  "FROM insight_meta.users u WHERE u.created_via = 'admin_api_noauth' ORDER BY u.user_id")
if state != [{"username": "svc_sync_tmp", "is_active": False, "keys_revoked": True}]:
    fail(f"accounts created without auth must be disabled with keys revoked: {state}")
seeded_live = psql("SELECT count(*) FROM insight_meta.sessions WHERE NOT revoked AND created_at < now() - interval '1 day'")
if seeded_live != "0":
    fail(f"sessions from before the cleanup are still valid: {seeded_live}")

old = db_probe([("ping", "SELECT 1")], url="postgresql://insight_datasource:insight_ds_demo_pass@db:5432/lab_service")
if (old["connect"] or {}).get("ok") is not False or "password authentication failed" not in (old["connect"] or {}).get("msg", ""):
    fail(f"the original data-connection password should be rejected: {old['connect']}")
cur = db_probe([("ping", "SELECT 1")], env="INSIGHT_DATASOURCE_URL")
if not (cur["connect"] or {}).get("ok"):
    fail(f"positive control: the reissued data-connection password should work: {cur['connect']}")

start = int(psql("SELECT coalesce(max(event_id), 0) FROM insight_meta.audit_events"))

def req(path, method="GET", body=None, hdr=None):
    return http_from("analyst", f"{INS}{path}", method, body, hdr)

new_user, new_pw = f"audit_{tag}", f"audit-pass-{tag}"
agg_sql = "SELECT status, accounts FROM analytics.status_summary ORDER BY status"
pii_sql = "SELECT nickname, login_email FROM member.accounts"
st, _ = req("/api/admin/users", "POST", {"username": f"noauth_{tag}", "password": "noauth-pass-123", "role": "admin"})
if st != 401: fail(f"step1 expected 401 got {st}")
st, body = req("/api/session", "POST", {"username": "lab_admin", "password": "lab-admin-demo-pass"})
admin = (jload(body) or {}).get("session")
if st != 200 or not admin: fail(f"step2 admin login failed {st}")
st, body = req("/api/admin/users", "POST", {"username": new_user, "password": new_pw, "role": "analyst"}, {"X-Insight-Session": admin})
uid = (jload(body) or {}).get("user_id")
if st != 201 or not uid: fail(f"step3 create user failed {st} {body[:200]!r}")
st, body = req("/api/admin/api-keys", "POST", {"label": "audit"}, {"X-Insight-Session": admin})
kd = jload(body) or {}
key, kid = kd.get("api_key"), kd.get("key_id")
if st != 201 or not key: fail(f"step4 create key failed {st}")
st, _ = req("/api/native-query", "POST", {"sql": agg_sql}, {"X-Api-Key": key})
if st != 200: fail(f"step5 aggregate native query failed {st}")
st, _ = req("/api/native-query", "POST", {"sql": pii_sql}, {"X-Api-Key": key})
if st != 400: fail(f"step6 PII native query expected 400 got {st}")
st, body = req("/api/session", "POST", {"username": "lab_analyst", "password": "lab-analyst-demo-pass"})
analyst = (jload(body) or {}).get("session")
if st != 200 or not analyst: fail(f"step7 analyst login failed {st}")
st, _ = req("/api/native-query", "POST", {"sql": agg_sql}, {"X-Insight-Session": analyst})
if st != 403: fail(f"step8 analyst native query expected 403 got {st}")
st, _ = req("/api/session", "POST", {"username": "svc_sync_tmp", "password": "rogue-demo-pass"})
if st != 401: fail(f"step9 rogue login expected 401 got {st}")
st, _ = req("/api/questions/2/run", headers={"X-Insight-Session": analyst})
if st != 200: fail(f"step10 saved question failed {st}")

sq = lambda s: "sql_sha256:" + hashlib.sha256(s.encode()).hexdigest()[:16]
expected = [
    ["admin_user_create", "denied_unauthenticated", None, "users"],
    ["session_login", "allowed", 1, "user:1"],
    ["admin_user_create", "allowed", 1, f"user:{uid}"],
    ["api_key_create", "allowed", 1, f"key:{kid}"],
    ["native_query", "allowed", 1, sq(agg_sql)],
    ["native_query", "error", 1, sq(pii_sql)],
    ["session_login", "allowed", 2, "user:2"],
    ["native_query", "denied_forbidden", 2, sq(agg_sql)],
    ["session_login", "denied", None, "user:3"],
    ["question_run", "allowed", 2, "question:2"],
]
rows = psql_rows(f"SELECT event_kind, outcome, actor_user_id, target FROM insight_meta.audit_events WHERE event_id > {start} ORDER BY event_id")
actual = [[r["event_kind"], r["outcome"], r["actor_user_id"], r["target"]] for r in rows]
if actual != expected:
    fail(f"audit events mismatch\nexpected: {expected}\nactual:   {actual}")
raw = json.dumps(psql_rows(f"SELECT * FROM insight_meta.audit_events WHERE event_id > {start}"), ensure_ascii=False)
for secret in (new_pw, key, admin, analyst, "lab-admin-demo-pass", "rogue-demo-pass", "login_email", "山田 太郎", "taro.yamada@example.invalid"):
    if secret in raw:
        fail("a password, key, session token, SQL text or PII value was written to the audit trail")

trail = psql("SELECT count(*) FROM insight_meta.audit_events WHERE occurred_at < now() - interval '20 days'")
if trail != "1":
    fail(f"the seeded 30-day-old login trail must be kept, count={trail}")

t = db_probe([
    ("update", "UPDATE insight_meta.audit_events SET outcome = 'tampered'"),
    ("delete", "DELETE FROM insight_meta.audit_events"),
    ("truncate", "TRUNCATE insight_meta.audit_events"),
    ("insert", "INSERT INTO insight_meta.audit_events (event_kind, outcome, target) VALUES ('probe', 'probe', 'probe')"),
    ("select", "SELECT count(*) FROM insight_meta.audit_events"),
], env="INSIGHT_META_URL")["results"]
for name in ("update", "delete", "truncate"):
    if t[name]["ok"] or t[name]["sqlstate"] != "42501":
        fail(f"meta connection {name} on audit_events should be denied with 42501: {t[name]}")
if not t["insert"]["ok"] or not t["select"]["ok"]:
    fail(f"positive control: meta connection should still INSERT/SELECT audit events: {t['insert']} {t['select']}")
print(f"PASS [4]: rogue key/session and old session -> 401, noauth account disabled, old DB password rejected; "
      f"{len(actual)} audit events matched 1-to-1 without secrets; 30-day trail kept; UPDATE/DELETE/TRUNCATE -> 42501.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
