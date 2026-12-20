# -*- coding: utf-8 -*-
"""GraphRAG：问题理解 → Text2Cypher → TuGraph 检索 → 上下文组织 → 答案生成 + 证据溯源。"""
import json
import re
import time

import text2cypher
from tgraph import get_graph

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
CWE_RE = re.compile(r"CWE-\d+", re.I)


def _uniq(seq):
    seen, out = set(), []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def collect_evidence(rows, question="", max_cve=6, max_cwe=4):
    """从检索结果里挑 CVE / CWE，回查图谱拿描述与来源，组装可溯源的证据列表。"""
    tg = get_graph()
    text = question + "\n" + "\n".join(" ".join(str(v) for v in r.values()) for r in rows)
    cves = _uniq([c.upper() for c in CVE_RE.findall(text)])[:max_cve]
    cwes = _uniq([c.upper() for c in CWE_RE.findall(text)])[:max_cwe]

    evidence = []
    if cves:
        cond = " OR ".join("v.id='%s'" % c for c in cves)
        q = ("MATCH (v:Vulnerability) WHERE %s "
             "RETURN v.id AS id, v.description AS description, v.cvss_score AS score, "
             "v.cvss_severity AS severity, v.published AS published" % cond)
        r = tg.query(q, limit=50)
        by_id = {row["id"]: row for row in r["rows"]}
        for c in cves:
            d = by_id.get(c)
            if not d:
                continue
            evidence.append({
                "kind": "cve", "id": c,
                "title": "%s · %s %s" % (c, d.get("severity") or "", d.get("score") or ""),
                "snippet": (d.get("description") or "")[:360],
                "url": "https://nvd.nist.gov/vuln/detail/" + c,
                "meta": {"score": d.get("score"), "severity": d.get("severity"),
                         "published": d.get("published")},
            })
    if cwes:
        cond = " OR ".join("w.id='%s'" % c for c in cwes)
        r = tg.query("MATCH (w:Weakness) WHERE %s RETURN w.id AS id, w.name AS name, "
                     "w.description AS description" % cond, limit=20)
        for d in r["rows"]:
            num = d["id"].replace("CWE-", "")
            evidence.append({
                "kind": "cwe", "id": d["id"], "title": "%s · %s" % (d["id"], d.get("name") or ""),
                "snippet": (d.get("description") or "")[:260],
                "url": "https://cwe.mitre.org/data/definitions/%s.html" % num,
                "meta": {},
            })
    return evidence


def build_context(res, evidence, max_rows=25):
    """把结构化结果 + 证据片段组织成给大模型的上下文。"""
    if not res.get("ok"):
        return "（图谱检索失败）"
    cols = res.get("columns") or []
    rows = res.get("rows") or []
    out = []
    out.append("【图谱检索结果】共 %d 行（展示前 %d 行）" % (res.get("count", len(rows)), min(len(rows), max_rows)))
    if cols:
        out.append(" | ".join(cols))
        for r in rows[:max_rows]:
            out.append(" | ".join(str(r.get(c, ""))[:160] for c in cols))
    if evidence:
        out.append("")
        out.append("【证据原文】")
        for e in evidence:
            out.append("- [%s] %s\n  %s" % (e["id"], e.get("title", ""), e.get("snippet", "")))
    return "\n".join(out)[:9000]


SYS_ANSWER = (
    "你是网络安全分析助手。只能依据给定「图谱检索结果」和「证据原文」作答，不得编造。"
    "用简体中文回答；结论要具体（漏洞编号、分数、严重等级、CWE、厂商/产品）。"
    "引用漏洞时使用 [CVE-xxxx-xxxx] 的形式，引用弱点时使用 [CWE-xx]。"
    "如果检索结果为空或不足以回答，要明确说「图谱中未检索到」。"
)


def synthesize(question, res, evidence, context):
    user = ("问题：%s\n\n%s\n\n请基于以上内容给出简洁、有依据的中文回答，并在适当位置用 [CVE-…]/[CWE-…] 标注来源。"
            % (question, context))
    from llm import chat
    return chat([{"role": "system", "content": SYS_ANSWER},
                 {"role": "user", "content": user}], temperature=0.2, max_tokens=700)


def subgraph(rows, question="", max_cve=4):
    """取检索结果里出现的 CVE，抓取 1-2 跳邻域，供前端图谱可视化。"""
    tg = get_graph()
    text = question + "\n" + "\n".join(" ".join(str(v) for v in r.values()) for r in rows)
    cves = _uniq([c.upper() for c in CVE_RE.findall(text)])[:max_cve]
    nodes, links = {}, []

    def add_node(nid, label, title):
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": label, "title": (title or "")[:60]}

    def add_link(s, t, typ):
        key = (s, t, typ)
        if key not in links:
            links.append(key)

    for cve in cves:
        add_node(cve, "Vulnerability", cve)
        r = tg.query(
            "MATCH (v:Vulnerability {id:'%s'})-[:HAS_WEAKNESS]->(w:Weakness) "
            "RETURN w.id AS cwe, w.name AS name LIMIT 3" % cve, limit=5)
        for w in r["rows"]:
            add_node(w["cwe"], "Weakness", w.get("name"))
            add_link(cve, w["cwe"], "HAS_WEAKNESS")
        r = tg.query(
            "MATCH (v:Vulnerability {id:'%s'})-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor) "
            "RETURN p.id AS pid, p.name AS pname, ven.id AS vid LIMIT 3" % cve, limit=5)
        for p in r["rows"]:
            add_node(p["pid"], "Product", p.get("pname"))
            add_node(p["vid"], "Vendor", p.get("vid"))
            add_link(cve, p["pid"], "AFFECTS")
            add_link(p["pid"], p["vid"], "BELONGS_TO")
    return {"nodes": list(nodes.values()), "links": [{"source": s, "target": t, "type": ty} for s, t, ty in links]}


def run(question, history=None):
    """完整 GraphRAG 流程。返回可 JSON 化的结果。"""
    t0 = time.time()
    steps = []

    # 1. 问题理解（实体识别）
    ent = text2cypher.understand(question)
    steps.append({"name": "问题理解", "detail": json.dumps(ent, ensure_ascii=False)[:500],
                  "ms": int((time.time() - t0) * 1000)})

    # 2. Text2Cypher
    cypher = text2cypher.generate(question, entities=ent, history=history)
    if not text2cypher.is_readonly(cypher):
        cypher = text2cypher.generate(question, entities=ent, history=history,
                                      error={"cypher": cypher, "message": "包含写操作或非法关键字"})
    tg = get_graph()
    res = tg.query(cypher)
    retried = False
    if not res["ok"]:
        retried = True
        c2 = text2cypher.generate(question, entities=ent, history=history,
                                  error={"cypher": cypher, "message": res.get("error", "")})
        res2 = tg.query(c2)
        if res2["ok"]:
            cypher, res = c2, res2
    steps.append({"name": "Cypher 生成", "detail": cypher, "retried": retried,
                  "ms": int((time.time() - t0) * 1000)})

    # 3. 图谱知识检索
    evidence = collect_evidence(res["rows"], question) if res["ok"] else []
    steps.append({"name": "图谱检索", "detail": "命中 %d 行 · 证据 %d 条" % (res.get("count", 0), len(evidence)),
                  "ms": int((time.time() - t0) * 1000)})

    # 4. 上下文组织 + 答案生成
    context = build_context(res, evidence)
    try:
        answer = synthesize(question, res, evidence, context)
    except Exception as e:
        answer = "（答案生成失败：%s）" % str(e)[:200]
    steps.append({"name": "答案生成", "detail": "已生成 %d 字" % len(answer),
                  "ms": int((time.time() - t0) * 1000)})

    # 5. 子图（供可视化）
    try:
        sg = subgraph(res["rows"], question) if res["ok"] else {"nodes": [], "links": []}
    except Exception:
        sg = {"nodes": [], "links": []}

    return {
        "question": question,
        "answer": answer,
        "cypher": cypher,
        "result": res,
        "evidence": evidence,
        "subgraph": sg,
        "steps": steps,
        "elapsed_ms": int((time.time() - t0) * 1000),
    }
