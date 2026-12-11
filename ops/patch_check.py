#!/usr/bin/env python3
"""毎日の脆弱性確認（教材用）。

台帳（ops/inventory.json）の各ソフトウェアの版を、脆弱性情報（ops/advisories.json）の修正版と比べ、
対応期限（ops/policy.json の深刻度ごとの日数）を過ぎた未更新を OVERDUE として出す。
台帳に載っていないソフトウェアの脆弱性情報は UNINVENTORIED として出す（黙って読み飛ばさない）。
OVERDUE か UNINVENTORIED が1件でもあれば終了コード 1。期限内の未更新は OPEN（終了コード 0）。

使い方: python3 ops/patch_check.py [--today YYYY-MM-DD] [--inventory PATH] [--advisories PATH] [--policy PATH]
"""
import argparse
import json
import pathlib
import sys
from datetime import date, timedelta

ROOT = pathlib.Path(__file__).resolve().parent


def ver(text: str) -> tuple:
    return tuple(int(x) for x in text.strip().split("."))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--today", default=date.today().isoformat())
    ap.add_argument("--inventory", default=str(ROOT / "inventory.json"))
    ap.add_argument("--advisories", default=str(ROOT / "advisories.json"))
    ap.add_argument("--policy", default=str(ROOT / "policy.json"))
    a = ap.parse_args()

    today = date.fromisoformat(a.today)
    inventory = json.loads(pathlib.Path(a.inventory).read_text(encoding="utf-8"))
    advisories = json.loads(pathlib.Path(a.advisories).read_text(encoding="utf-8"))
    policy = json.loads(pathlib.Path(a.policy).read_text(encoding="utf-8"))
    installed = {c["component"]: c for c in inventory["components"]}

    overdue = 0
    open_items = 0
    uninventoried = 0
    for adv in advisories["advisories"]:
        comp = installed.get(adv["component"])
        if comp is None:
            # 台帳に無いソフトウェアの脆弱性情報は、版を確かめられないので失敗として出す
            uninventoried += 1
            print(f"UNINVENTORIED {adv['id']} {adv['component']} is not in the inventory")
            continue
        if ver(comp["version"]) >= ver(adv["fixed_in"]):
            print(f"OK       {adv['id']} {adv['component']} {comp['version']} >= {adv['fixed_in']}")
            continue
        deadline = date.fromisoformat(adv["published"]) + timedelta(days=int(policy["due_days"][adv["severity"]]))
        if today > deadline:
            overdue += 1
            print(f"OVERDUE  {adv['id']} {adv['component']} {comp['version']} < {adv['fixed_in']} (deadline {deadline})")
        else:
            open_items += 1
            print(f"OPEN     {adv['id']} {adv['component']} {comp['version']} < {adv['fixed_in']} (deadline {deadline})")

    print(f"SUMMARY today={today} components={len(installed)} overdue={overdue} open={open_items} uninventoried={uninventoried}")
    return 1 if (overdue or uninventoried) else 0


if __name__ == "__main__":
    sys.exit(main())
