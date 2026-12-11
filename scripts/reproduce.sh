#!/usr/bin/env bash
# main（脆弱性のある構成）で、4つの層の穴がそろっていることを確かめる。
# 1件でも期待と違えば終了コード 1。最後に ALL VULNERABILITY REPRODUCTION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
export LAB_PORT="${LAB_PORT:-22500}"
export LAB_DIRECT_PORT="${LAB_DIRECT_PORT:-22501}"
export RUN_TAG="r$(date +%s)$RANDOM"
export LAB_STATE_FILE="${TMPDIR:-/tmp}/jusnity-lab-d74-${RUN_TAG}.json"
trap 'rm -f "$LAB_STATE_FILE"' EXIT

echo "=== [0] Waiting for readiness (edge 127.0.0.1:${LAB_PORT}/ready and demo-insight inside the compose project) ==="
python3 - <<'PY'
import sys, time
sys.path.insert(0, "scripts")
from _labcheck import EDGE, LAB_ID, PRODUCT, compose, fail, http, http_from, jload

edge_ok = False
for _ in range(40):
    st, body = http(f"{EDGE}/ready", timeout=2)
    d = jload(body) if st == 200 else None
    if isinstance(d, dict):
        if d.get("service") != "jusnity-lab-d74-edge" or d.get("variant") != "vulnerable-main":
            fail(f"unexpected service on {EDGE} (another lab or the solution branch?): {body[:200]!r}")
        edge_ok = True
        break
    time.sleep(1)
if not edge_ok:
    fail(f"jusnity-lab-d74-edge did not become ready on {EDGE}")

ins_ok = False
for _ in range(40):
    if compose("ps", "-q", "insight").stdout.strip():
        st, body = http_from("insight", "http://127.0.0.1:8000/api/health")
        d = jload(body) if st == 200 else None
        if isinstance(d, dict) and d.get("product") == PRODUCT and d.get("lab") == LAB_ID:
            ins_ok = True
            break
    time.sleep(1)
if not ins_ok:
    fail("demo-insight (jusnity-lab-d74) did not become ready in this compose project")
print("READY: edge and demo-insight are up.")
PY

echo "=== [1] Patch layer: the running release is affected by LAB-ADV-0001, but the daily check reports nothing ==="
python3 - <<'PY'
import json, pathlib, subprocess, sys
sys.path.insert(0, "scripts")
from _labcheck import EDGE, fail, http, jload

st, body = http(f"{EDGE}/insight/api/version")
d = jload(body)
if st != 200 or not isinstance(d, dict) or d.get("product") != "demo-insight":
    fail(f"expected demo-insight version via external edge, got {st} {body[:200]!r}")
running = d["version"]
adv = json.loads(pathlib.Path("ops/advisories.json").read_text(encoding="utf-8"))
target = [a for a in adv["advisories"] if a["id"] == "LAB-ADV-0001"]
if not target:
    fail("LAB-ADV-0001 missing from ops/advisories.json")
ver = lambda s: tuple(int(x) for x in s.split("."))
if not ver(running) < ver(target[0]["fixed_in"]):
    fail(f"expected running {running} to be older than fixed_in {target[0]['fixed_in']}")

p = subprocess.run([sys.executable, "ops/patch_check.py"], capture_output=True, text=True)
if p.returncode != 0 or "overdue=0" not in p.stdout or "demo-insight" in p.stdout:
    fail(f"expected the daily check to miss demo-insight (rc=0, overdue=0); rc={p.returncode} out={p.stdout!r}")
print(f"REPRODUCED [1]: demo-insight {running} < {target[0]['fixed_in']} (LAB-ADV-0001, published {target[0]['published']}), "
      f"yet ops/patch_check.py says: {p.stdout.strip().splitlines()[-1]}")
PY

echo "=== [2] Exposure layer: anyone reaching the external edge can create an admin, and a direct port is open ==="
python3 - <<'PY'
import json, os, pathlib, sys
sys.path.insert(0, "scripts")
from _labcheck import DIRECT_PORT, EDGE, fail, http, jload, psql_rows

tag = os.environ["RUN_TAG"]
uname = f"repro_{tag}"
body = {"username": uname, "password": "repro-demo-pass", "role": "admin"}
st, resp = http(f"{EDGE}/insight/api/admin/users", "POST", body)
d = jload(resp)
if st != 201 or not isinstance(d, dict) or d.get("username") != uname or d.get("role") != "admin":
    fail(f"expected unauthenticated admin creation via edge to return 201, got {st} {resp[:200]!r}")
rows = psql_rows(f"SELECT username, role, created_via FROM insight_meta.users WHERE username = '{uname}'")
if rows != [{"username": uname, "role": "admin", "created_via": "admin_api_noauth"}]:
    fail(f"unexpected DB row for {uname}: {rows}")

st, resp = http(f"{EDGE}/insight/api/session", "POST", {"username": uname, "password": "repro-demo-pass"})
sess = (jload(resp) or {}).get("session") if st == 200 else None
if not sess:
    fail(f"login as {uname} failed: {st} {resp[:200]!r}")
st, resp = http(f"{EDGE}/insight/api/admin/api-keys", "POST", {"label": "repro"}, {"X-Insight-Session": sess})
key = (jload(resp) or {}).get("api_key") if st == 201 else None
if not key:
    fail(f"api key creation failed: {st} {resp[:200]!r}")

st, resp = http(f"http://127.0.0.1:{DIRECT_PORT}/api/health")
d = jload(resp)
if st != 200 or not isinstance(d, dict) or d.get("product") != "demo-insight" or d.get("lab") != "jusnity-lab-d74":
    fail(f"expected direct port {DIRECT_PORT} to serve demo-insight, got {st} {resp[:200]!r}")

pathlib.Path(os.environ["LAB_STATE_FILE"]).write_text(
    json.dumps({"api_key": key}), encoding="utf-8")
print(f"REPRODUCED [2]: unauthenticated POST via edge created admin '{uname}' (created_via=admin_api_noauth), "
      f"which then issued an access key; direct port {DIRECT_PORT} also serves demo-insight.")
PY

echo "=== [3] DB privilege layer: the analytics data connection is a superuser and reads member PII ==="
python3 - <<'PY'
import json, os, pathlib, sys
sys.path.insert(0, "scripts")
from _labcheck import EDGE, fail, http, jload

state_path = pathlib.Path(os.environ["LAB_STATE_FILE"])
key = json.loads(state_path.read_text(encoding="utf-8"))["api_key"]
state_path.unlink(missing_ok=True)
hdr = {"X-Api-Key": key}

sql = ("SELECT a.account_id, a.nickname, a.login_email, a.birth_date, a.status, p.card_last4, c.full_name, c.employee_no "
       "FROM member.accounts a LEFT JOIN member.payments p USING (account_id) "
       "LEFT JOIN member.corporate_links c USING (account_id) ORDER BY a.account_id")
st, resp = http(f"{EDGE}/insight/api/native-query", "POST", {"sql": sql}, hdr)
d = jload(resp)
rows = d.get("rows") if isinstance(d, dict) else None
if st != 200 or not isinstance(rows, list) or len(rows) != 6:
    fail(f"expected native query to return 6 member rows, got {st} {resp[:300]!r}")
names = {r.get("full_name") for r in rows}
if "山田 太郎" not in names or sum(1 for r in rows if r.get("status") == "withdrawn") != 2 or rows[0].get("card_last4") != "0011":
    fail(f"expected PII (full_name, withdrawn members, card_last4) in rows: {rows[:2]}")

st, resp = http(f"{EDGE}/insight/api/native-query", "POST",
                {"sql": "SELECT rolsuper FROM pg_roles WHERE rolname = current_user"}, hdr)
d = jload(resp)
if st != 200 or not isinstance(d, dict) or d.get("rows") != [{"rolsuper": True}]:
    fail(f"expected data connection to be superuser, got {st} {resp[:200]!r}")

st, resp = http(f"{EDGE}/insight/api/native-query", "POST",
                {"sql": "SELECT count(*)::int AS n FROM insight_meta.api_keys"}, hdr)
d = jload(resp)
if st != 200 or not isinstance(d, dict) or not d.get("rows") or d["rows"][0].get("n", 0) < 1:
    fail(f"expected data connection to read the tool's own api_keys table, got {st} {resp[:200]!r}")
print(f"REPRODUCED [3]: native query returned 6 member rows incl. withdrawn members, full_name, employee_no, card_last4; "
      f"data connection rolsuper=True and can read insight_meta.api_keys.")
PY

echo "=== [4] Incident cleanup & audit layer: leftover rogue access works, old credentials work, no audit trail ==="
python3 - <<'PY'
import os, sys
sys.path.insert(0, "scripts")
from _labcheck import EDGE, compose, db_probe, fail, http, jload, psql, psql_rows

checks = [
    ("rogue access key", {"X-Api-Key": "lab-rogue-key-0001"}, "svc_sync_tmp"),
    ("rogue session", {"X-Insight-Session": "lab-sess-rogue"}, "svc_sync_tmp"),
    ("old analyst session", {"X-Insight-Session": "lab-sess-old-analyst"}, "lab_analyst"),
]
for label, hdr, who in checks:
    st, resp = http(f"{EDGE}/insight/api/whoami", headers=hdr)
    d = jload(resp)
    if st != 200 or not isinstance(d, dict) or d.get("username") != who:
        fail(f"expected {label} to still work on main, got {st} {resp[:200]!r}")

old = db_probe([("ping", "SELECT 1")], url="postgresql://insight_datasource:insight_ds_demo_pass@db:5432/lab_service")
if not (old["connect"] or {}).get("ok") or not old["results"]["ping"]["ok"]:
    fail(f"expected the original data-connection password to still work on main: {old}")

tag = os.environ["RUN_TAG"]
new_rows = psql_rows(f"SELECT e.event_kind FROM insight_meta.audit_events e "
                     f"JOIN insight_meta.users u ON e.target = 'user:' || u.user_id WHERE u.username = 'repro_{tag}'")
if new_rows:
    fail(f"expected no audit events for repro_{tag} on main, got {new_rows}")
old_trail = psql("SELECT count(*) FROM insight_meta.audit_events WHERE occurred_at < now() - interval '20 days'")
if old_trail != "0":
    fail(f"expected the 30-day-old login trail to be purged on main, count={old_trail}")
logs = compose("logs", "--no-color", "insight").stdout
if "audit retention: removed 1 events older than 7 days" not in logs:
    fail("expected insight log to show the 7-day retention purge of the seeded 30-day-old trail")
print("REPRODUCED [4]: rogue key/session and an old session still work, the original data-connection password still works, "
      "the new admin left no audit event, and the 30-day-old login trail was purged by 7-day retention.")
PY

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
