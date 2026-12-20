# -*- coding: utf-8 -*-
"""宽松准确率（Relaxed EX）：允许生成结果比金标准多返回列。

统计口径：
  - 严格 EX：结果集（所有列）完全一致
  - 宽松 EX：若存在一个列子集（或单个列的值集合）与金标准一致，则视为正确
"""
import csv
import io
import json
import os
import sys

ROOT = r"D:\dsh\workplace\专业综合实践作业\tugraph-assignment4"
sys.path.insert(0, os.path.join(ROOT, "app"))
import os as _os
_os.chdir(ROOT)
from tgraph import get_graph  # noqa: E402


def canon(v):
    if isinstance(v, float):
        return round(v, 2)
    if isinstance(v, (int, bool)):
        return v
    s = str(v).strip()
    try:
        return round(float(s), 2)
    except Exception:
        return s


def rows_of(res):
    return res.get("rows", [])


def relaxed(gen, gold):
    """gen/gold 是 list[dict]；返回 True 表示宽松意义下正确。"""
    if not gold:
        return len(gen) == 0
    gcols = list(gold[0].keys())
    ncols = list(gen[0].keys()) if gen else []
    gset = {tuple(canon(r[c]) for c in gcols) for r in gold}
    if len(gcols) == 1:
        gv = {canon(r[gcols[0]]) for r in gold}
        for c in ncols:
            if {canon(r[c]) for r in gen} == gv:
                return True
        return False
    # 多列：按同名列优先，其次按位置前缀
    if all(c in ncols for c in gcols):
        if {tuple(canon(r[c]) for c in gcols) for r in gen} == gset:
            return True
    if len(ncols) >= len(gcols) and {tuple(canon(r[c]) for c in ncols[:len(gcols)]) for r in gen} == gset:
        return True
    return False


def main():
    p = os.path.join(ROOT, "data", "eval", "text2cypher_details.csv")
    rows = list(csv.DictReader(io.open(p, encoding="utf-8")))
    tg = get_graph()
    hit = 0
    detail = []
    for r in rows:
        res = tg.query(r["cypher"], limit=500)
        gold = tg.query(r["gold"], limit=500)
        ok = relaxed(rows_of(res), rows_of(gold))
        if ok:
            hit += 1
        detail.append((r["id"], r["kind"], ok, r["match"] == "True"))
    strict = sum(1 for x in detail if x[3])
    print("strict: %d/%d = %.2f%%" % (strict, len(rows), strict / len(rows) * 100))
    print("relaxed: %d/%d = %.2f%%" % (hit, len(rows), hit / len(rows) * 100))
    for k in ("single", "relation", "aggregate", "multihop"):
        sub = [x for x in detail if x[1] == k]
        print("  %-9s relaxed %d/%d" % (k, sum(1 for x in sub if x[2]), len(sub)))
    json.dump({"relaxed_hit": hit, "total": len(rows), "relaxed_acc": round(hit / len(rows) * 100, 2),
               "strict_hit": strict},
              io.open(os.path.join(ROOT, "data", "eval", "text2cypher_relaxed.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
