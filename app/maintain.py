# -*- coding: utf-8 -*-
"""场景B 动态知识图谱：CVE 知识的新增 / 修改 / 删除（增量维护）。"""
import json
import re

import db
from tgraph import get_graph, TuGraphError

SAFE_ID = re.compile(r"^[A-Za-z0-9_\-:./~%]+$")


def cy(s):
    """Cypher 字符串转义。"""
    if s is None:
        return ""
    return str(s).replace("\\", "\\\\").replace("'", "''").replace("\n", " ").replace("\r", " ")


def _q(tg, cypher):
    r = tg.cypher(cypher)
    if "error" in r:
        raise TuGraphError(str(r["error"])[:300])
    return r


def _exists(tg, label, nid):
    r = tg.query("MATCH (n:%s {id:'%s'}) RETURN n.id AS id LIMIT 1" % (label, cy(nid)), limit=1)
    return bool(r.get("rows"))


def _ensure_weakness(tg, wid, name=""):
    if _exists(tg, "Weakness", wid):
        return
    _q(tg, "CREATE (w:Weakness {id:'%s', name:'%s', abstraction:'', description:''})" % (cy(wid), cy(name)))


def _ensure_vendor(tg, vid):
    if _exists(tg, "Vendor", vid):
        return
    _q(tg, "CREATE (v:Vendor {id:'%s', name:'%s'})" % (cy(vid), cy(vid)))


def _ensure_product(tg, vendor, product):
    pid = "%s:%s" % (vendor, product)
    _ensure_vendor(tg, vendor)
    if not _exists(tg, "Product", pid):
        _q(tg, "CREATE (p:Product {id:'%s', name:'%s', vendor:'%s'})" % (cy(pid), cy(product), cy(vendor)))
        _q(tg, "MATCH (p:Product {id:'%s'}), (v:Vendor {id:'%s'}) CREATE (p)-[:BELONGS_TO]->(v)" % (cy(pid), cy(vendor)))
    return pid


def _edge_exists(tg, a_label, a_id, rel, b_label, b_id):
    q = ("MATCH (a:%s {id:'%s'})-[:%s]->(b:%s {id:'%s'}) RETURN 1 AS x LIMIT 1"
         % (a_label, cy(a_id), rel, b_label, cy(b_id)))
    r = tg.query(q, limit=1)
    return bool(r.get("rows"))


NUMERIC_FIELDS = {'cvss_score'}


def _lit(k, v):
    if k in NUMERIC_FIELDS:
        try:
            return str(float(v))
        except Exception:
            return '0.0'
    return "'%s'" % cy(v)

VULN_FIELDS = [
    ("description", "STRING"), ("published", "STRING"), ("last_modified", "STRING"),
    ("vuln_status", "STRING"), ("cvss_version", "STRING"), ("cvss_score", "DOUBLE"),
    ("cvss_severity", "STRING"), ("cvss_vector", "STRING"), ("attack_vector", "STRING"),
    ("attack_complexity", "STRING"), ("privileges_required", "STRING"),
    ("user_interaction", "STRING"), ("confidentiality_impact", "STRING"),
    ("integrity_impact", "STRING"), ("availability_impact", "STRING"), ("scope", "STRING"),
]


def upsert_cve(payload, operator="system"):
    """新增或修改一条 CVE（可带 cwes / products）。返回动作描述。"""
    tg = get_graph()
    cid = (payload.get("id") or "").strip()
    if not cid or not SAFE_ID.match(cid):
        raise ValueError("非法 CVE id")

    exists = _exists(tg, "Vulnerability", cid)
    fields = [(k, v) for k, v in payload.items() if k in dict(VULN_FIELDS) and v is not None]

    if exists:
        sets = ", ".join("v.%s = %s" % (k, _lit(k, v)) for k, v in fields)
        if sets:
            _q(tg, "MATCH (v:Vulnerability {id:'%s'}) SET %s" % (cy(cid), sets))
        action = "UPDATE"
    else:
        pairs = ["id:'%s'" % cy(cid)]
        for k, v in fields:
            pairs.append("%s:%s" % (k, _lit(k, v)))
        _q(tg, "CREATE (v:Vulnerability {%s})" % ", ".join(pairs))
        action = "ADD"

    # 弱点
    for w in payload.get("cwes") or []:
        wid = str(w).upper().strip()
        if not wid.startswith("CWE-"):
            continue
        _ensure_weakness(tg, wid)
        if not _edge_exists(tg, "Vulnerability", cid, "HAS_WEAKNESS", "Weakness", wid):
            _q(tg, "MATCH (v:Vulnerability {id:'%s'}), (w:Weakness {id:'%s'}) CREATE (v)-[:HAS_WEAKNESS]->(w)" % (cy(cid), cy(wid)))

    # 受影响产品
    for prod in payload.get("products") or []:
        vendor = (prod.get("vendor") or "").strip().lower()
        product = (prod.get("product") or "").strip().lower()
        if not vendor or not product:
            continue
        pid = _ensure_product(tg, vendor, product)
        if not _edge_exists(tg, "Vulnerability", cid, "AFFECTS", "Product", pid):
            _q(tg, "MATCH (v:Vulnerability {id:'%s'}), (p:Product {id:'%s'}) "
                   "CREATE (v)-[:AFFECTS {version:'%s', part:'a', start_incl:'', start_excl:'', end_incl:'', end_excl:''}]->(p)"
                % (cy(cid), cy(pid), cy(prod.get("version", ""))))

    db.log_change(operator, action, cid,
                  "fields=%d cwes=%d products=%d" % (len(fields), len(payload.get("cwes") or []),
                                                    len(payload.get("products") or [])))
    return {"action": action, "id": cid}


def delete_cve(cid, operator="system"):
    tg = get_graph()
    if not _exists(tg, "Vulnerability", cid):
        raise ValueError("CVE 不存在: %s" % cid)
    _q(tg, "MATCH (v:Vulnerability {id:'%s'}) DETACH DELETE v" % cy(cid))
    db.log_change(operator, "DELETE", cid, "删除漏洞节点及其边")
    return {"action": "DELETE", "id": cid}


def overview():
    """概览统计。"""
    tg = get_graph()
    q = {
        "vulnerabilities": "MATCH (v:Vulnerability) RETURN COUNT(v) AS c",
        "vendors": "MATCH (v:Vendor) RETURN COUNT(v) AS c",
        "products": "MATCH (v:Product) RETURN COUNT(v) AS c",
        "weaknesses": "MATCH (v:Weakness) RETURN COUNT(v) AS c",
        "references": "MATCH (v:Reference) RETURN COUNT(v) AS c",
        "affects": "MATCH ()-[r:AFFECTS]->() RETURN COUNT(r) AS c",
        "has_weakness": "MATCH ()-[r:HAS_WEAKNESS]->() RETURN COUNT(r) AS c",
        "has_reference": "MATCH ()-[r:HAS_REFERENCE]->() RETURN COUNT(r) AS c",
        "belongs_to": "MATCH ()-[r:BELONGS_TO]->() RETURN COUNT(r) AS c",
        "child_of": "MATCH ()-[r:CHILD_OF]->() RETURN COUNT(r) AS c",
    }
    out = {}
    for k, cypher in q.items():
        try:
            out[k] = tg.rows(cypher)[0][0]
        except Exception:
            out[k] = None
    return out


def severity_dist():
    tg = get_graph()
    r = tg.query("MATCH (v:Vulnerability) RETURN v.cvss_severity AS severity, COUNT(v) AS c "
                 "ORDER BY c DESC", limit=20)
    return r.get("rows", [])


def top_vendors(n=10):
    tg = get_graph()
    q = ("MATCH (v:Vulnerability)-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor) "
         "RETURN ven.id AS vendor, COUNT(DISTINCT v) AS cve_count "
         "ORDER BY cve_count DESC LIMIT %d" % n)
    return tg.query(q, limit=n).get("rows", [])


def top_cwes(n=10):
    tg = get_graph()
    q = ("MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness) "
         "RETURN w.id AS cwe, w.name AS name, COUNT(DISTINCT v) AS cve_count "
         "ORDER BY cve_count DESC LIMIT %d" % n)
    return tg.query(q, limit=n).get("rows", [])
