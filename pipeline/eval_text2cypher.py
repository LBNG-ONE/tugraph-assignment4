# -*- coding: utf-8 -*-
"""作业4 · Text2Cypher 评测：执行准确率（Execution Accuracy）。

对 60 条测试集逐条：
  LLM 实体识别 → Schema 感知生成 Cypher → 只读校验 → 执行
  结果（集合）与金标准 Cypher 的结果比较 → 是否一致
输出 data/eval/text2cypher_eval.json + details.csv
"""
import csv
import io
import json
import os
import sys
import time

ROOT = r"D:\dsh\workplace\专业综合实践作业\tugraph-assignment4"
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "app"))
os.chdir(ROOT)

import config  # noqa: E402
import text2cypher  # noqa: E402
from tgraph import get_graph  # noqa: E402

TS = os.path.join(ROOT, "data", "eval", "testset_60.json")
OUT = os.path.join(ROOT, "data", "eval")


def canon_val(v):
    if isinstance(v, float):
        return round(v, 2)
    if isinstance(v, int):
        return v
    s = str(v).strip()
    try:
        f = float(s)
        return round(f, 2)
    except Exception:
        return s


def norm(rows):
    out = set()
    for r in rows:
        out.add(tuple(canon_val(x) for x in r.values()))
    return out


def main():
    with io.open(TS, "r", encoding="utf-8") as f:
        items = json.load(f)
    tg = get_graph()
    t0 = time.time()
    details = []
    hits = 0
    by_kind = {}

    for i, it in enumerate(items, 1):
        q = it["question"]
        try:
            ent = text2cypher.understand(q)
            cy = text2cypher.generate(q, entities=ent)
            if not text2cypher.is_readonly(cy):
                cy = text2cypher.generate(q, entities=ent, error={"cypher": cy, "message": "包含写操作"})
            res = tg.query(cy, limit=500)
            retried = False
            if not res["ok"]:
                retried = True
                cy2 = text2cypher.generate(q, entities=ent, error={"cypher": cy, "message": res.get("error", "")})
                res2 = tg.query(cy2, limit=500)
                if res2["ok"]:
                    cy, res = cy2, res2
            gold = tg.query(it["gold"], limit=500)
            ok_gold = gold["ok"]
            same = (res["ok"] and ok_gold and norm(res["rows"]) == norm(gold["rows"]))
            if same:
                hits += 1
            by_kind.setdefault(it["kind"], [0, 0])
            by_kind[it["kind"]][1] += 1
            if same:
                by_kind[it["kind"]][0] += 1
        except Exception as e:
            cy = cy if "cy" in dir() else ""
            res = {"ok": False, "error": str(e)[:200], "rows": []}
            gold = {"ok": False, "rows": []}
            same = False
            retried = False
        details.append({
            "id": it["id"], "kind": it["kind"], "question": q, "gold": it["gold"],
            "cypher": cy, "exec_ok": res.get("ok", False), "match": same,
            "retried": retried, "error": (res.get("error") or "")[:200],
            "n_rows": res.get("count", 0),
        })
        print("[%d/%d] %-7s %s  %s" % (i, len(items), it["kind"], "OK " if same else "MISS", q[:46]))

    ex = hits / len(items) * 100
    summary = {
        "total": len(items),
        "exact_match": hits,
        "exec_accuracy": round(ex, 2),
        "by_kind": {k: {"hit": v[0], "n": v[1], "acc": round(v[0] / v[1] * 100, 2)}
                    for k, v in by_kind.items()},
        "elapsed_sec": round(time.time() - t0, 1),
    }
    with io.open(os.path.join(OUT, "text2cypher_eval.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    with io.open(os.path.join(OUT, "text2cypher_details.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(details[0].keys()))
        w.writeheader()
        w.writerows(details)
    print("=" * 60)
    print("执行准确率 EX = %.2f%% (%d/%d)" % (ex, hits, len(items)))
    print(json.dumps(summary["by_kind"], ensure_ascii=False))
    print("耗时 %.0fs" % (time.time() - t0))


if __name__ == "__main__":
    main()
