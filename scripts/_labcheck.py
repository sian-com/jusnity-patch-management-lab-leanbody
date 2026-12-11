"""reproduce.sh と verify_fixed.sh が使う小さな道具（標準ライブラリだけ）。

- 判定は if と sys.exit で行う（python -O で消える assert は使わない）。
- docker compose exec の失敗・JSON の読み違いは「拒否された」と数えず、その場で FAIL にする。
- docker compose は呼び出し元（リポジトリ直下）の docker-compose.yml の name: を使う。
"""
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

PORT = int(os.environ.get("LAB_PORT", "22500"))
DIRECT_PORT = int(os.environ.get("LAB_DIRECT_PORT", "22501"))
EDGE = f"http://127.0.0.1:{PORT}"
LAB_ID = "jusnity-lab-d74"
PRODUCT = "demo-insight"


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def compose(*args: str, timeout: int = 90) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, timeout=timeout)


def http(url: str, method: str = "GET", body=None, headers=None, timeout: int = 6):
    """ホストから HTTP を送る。接続できないときは (-1, 理由) を返す。"""
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as e:
        return -1, f"ERR {e}"


_PROBE = r'''
import json, sys, urllib.error, urllib.request
s = json.loads(sys.argv[1])
data = None if s.get("body") is None else json.dumps(s["body"]).encode("utf-8")
req = urllib.request.Request(s["url"], data=data, method=s["method"])
if data is not None:
    req.add_header("Content-Type", "application/json")
for k, v in (s.get("headers") or {}).items():
    req.add_header(k, v)
try:
    with urllib.request.urlopen(req, timeout=6) as r:
        print(json.dumps({"status": r.status, "body": r.read().decode("utf-8", "replace")}))
except urllib.error.HTTPError as e:
    print(json.dumps({"status": e.code, "body": e.read().decode("utf-8", "replace")}))
except Exception as e:
    print(json.dumps({"status": -1, "body": "ERR " + type(e).__name__ + ": " + str(e)}))
'''


def http_from(service: str, url: str, method: str = "GET", body=None, headers=None):
    """コンテナ service の中から HTTP を送る（社内網からの利用を確かめる）。exec 自体の失敗は FAIL。"""
    spec = json.dumps({"url": url, "method": method, "body": body, "headers": headers or {}}, ensure_ascii=False)
    p = compose("exec", "-T", service, "python3", "-c", _PROBE, spec)
    if p.returncode != 0:
        fail(f"docker compose exec {service} failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    try:
        d = json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        fail(f"unexpected probe output from {service}: {p.stdout[-300:]!r}")
    return d["status"], d["body"]


def jload(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return None


def psql(sql: str) -> str:
    """db コンテナの中で postgres として SQL を流す（検査用の読み取り）。"""
    p = compose("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_service",
                "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql)
    if p.returncode != 0:
        fail(f"psql failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


def psql_rows(select_sql: str) -> list:
    # json_agg は複数行で出るので、最後の行ではなく出力全体を読む
    out = psql(f"SELECT coalesce(json_agg(t)::text, '[]') FROM ({select_sql}) t")
    rows = jload(out or "[]")
    if not isinstance(rows, list):
        fail(f"psql json_agg output was not a list: {out[:200]!r}")
    return rows


_DBPROBE = r'''
import json, os, sys, psycopg
s = json.loads(sys.argv[1])
url = s.get("url") or os.environ.get(s.get("env") or "", "")
out = {"connect": None, "results": {}}
try:
    conn = psycopg.connect(url, autocommit=True, connect_timeout=5)
except Exception as e:
    out["connect"] = {"ok": False, "error": type(e).__name__, "msg": str(e)[:300]}
    print(json.dumps(out, ensure_ascii=False)); sys.exit(0)
out["connect"] = {"ok": True}
with conn:
    for name, sql in s["queries"]:
        try:
            conn.execute("BEGIN READ WRITE")
            cur = conn.execute(sql)
            rows = [[str(v) for v in r] for r in cur.fetchall()] if cur.description else []
            out["results"][name] = {"ok": True, "sqlstate": None, "rowcount": cur.rowcount, "rows": rows[:20]}
        except psycopg.Error as e:
            out["results"][name] = {"ok": False, "sqlstate": e.sqlstate, "rowcount": None, "rows": []}
        finally:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
print(json.dumps(out, ensure_ascii=False))
'''


def db_probe(queries, env: str = "", url: str = "") -> dict:
    """insight コンテナの中から、指定の接続（環境変数名 env か url）で SQL を試し、成否と SQLSTATE を返す。
    各 SQL は BEGIN READ WRITE … ROLLBACK の中で流すので、成功しても変更は残らない。"""
    spec = json.dumps({"env": env, "url": url, "queries": queries}, ensure_ascii=False)
    p = compose("exec", "-T", "insight", "python3", "-c", _DBPROBE, spec)
    if p.returncode != 0:
        fail(f"db probe exec failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    d = jload(p.stdout.strip().splitlines()[-1] if p.stdout.strip() else "")
    if not isinstance(d, dict):
        fail(f"unexpected db probe output: {p.stdout[-300:]!r}")
    return d
