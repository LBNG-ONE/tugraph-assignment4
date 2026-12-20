# -*- coding: utf-8 -*-
"""生成作业4 的 Text2Cypher 测试集（60 条，4 类）。写入 data/eval/testset_60.json。"""
import io
import json
import os

OUT = r"D:\dsh\workplace\专业综合实践作业\tugraph-assignment4\data\eval\testset_60.json"
os.makedirs(os.path.dirname(OUT), exist_ok=True)

Q = []


def add(kind, question, gold):
    Q.append({"id": "Q%03d" % (len(Q) + 1), "kind": kind, "question": question, "gold": gold})


# ---------------- A. 单跳属性（16） ----------------
add("single", "CVE-2024-0193 的 CVSS 分数是多少？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'}) RETURN v.cvss_score AS cvss_score")
add("single", "CVE-2024-0193 的严重等级是什么？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'}) RETURN v.cvss_severity AS severity")
add("single", "CVE-2024-0193 属于哪个 CWE 弱点？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'})-[:HAS_WEAKNESS]->(w:Weakness) RETURN w.id AS cwe")
add("single", "CVE-2024-0193 的 CVSS 向量字符串是什么？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'}) RETURN v.cvss_vector AS vector")
add("single", "CVE-2024-11186 的 CVSS 分数是多少？",
    "MATCH (v:Vulnerability {id:'CVE-2024-11186'}) RETURN v.cvss_score AS cvss_score")
add("single", "CVE-2024-11186 的严重等级是什么？",
    "MATCH (v:Vulnerability {id:'CVE-2024-11186'}) RETURN v.cvss_severity AS severity")
add("single", "CVE-2024-0158 影响了多少个产品？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0158'})-[:AFFECTS]->(p:Product) RETURN COUNT(p) AS product_count")
add("single", "CVE-2024-52541 影响了多少个产品？",
    "MATCH (v:Vulnerability {id:'CVE-2024-52541'})-[:AFFECTS]->(p:Product) RETURN COUNT(p) AS product_count")
add("single", "CVE-2024-0158 的 CVSS 分数是多少？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0158'}) RETURN v.cvss_score AS cvss_score")
add("single", "CVE-2024-0193 的攻击向量是什么？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'}) RETURN v.attack_vector AS attack_vector")
add("single", "CVE-2024-0193 的攻击复杂度是什么？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'}) RETURN v.attack_complexity AS attack_complexity")
add("single", "CVE-2024-0193 的漏洞状态是什么？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'}) RETURN v.vuln_status AS vuln_status")
add("single", "CVE-2024-0193 的发布日期是什么？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'}) RETURN v.published AS published")
add("single", "CVE-2024-0193 关联了多少条参考链接？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'})-[:HAS_REFERENCE]->(r:Reference) RETURN COUNT(r) AS ref_count")
add("single", "CVE-2024-0193 的 CWE 名称是什么？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'})-[:HAS_WEAKNESS]->(w:Weakness) RETURN w.name AS cwe_name")
add("single", "CVE-2024-11186 关联了多少条参考链接？",
    "MATCH (v:Vulnerability {id:'CVE-2024-11186'})-[:HAS_REFERENCE]->(r:Reference) RETURN COUNT(r) AS ref_count")

# ---------------- B. 关系查询（14） ----------------
add("relation", "CVE-2024-0193 影响了哪些产品？（列出前 5 个）",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'})-[:AFFECTS]->(p:Product) RETURN p.id AS product LIMIT 5")
add("relation", "CWE-79 的父类 CWE 是什么？",
    "MATCH (w:Weakness {id:'CWE-79'})-[:CHILD_OF]->(p:Weakness) RETURN DISTINCT p.id AS parent_cwe")
add("relation", "CWE-89 的父类 CWE 是什么？",
    "MATCH (w:Weakness {id:'CWE-89'})-[:CHILD_OF]->(p:Weakness) RETURN DISTINCT p.id AS parent_cwe")
add("relation", "CWE-416 的父类 CWE 是什么？",
    "MATCH (w:Weakness {id:'CWE-416'})-[:CHILD_OF]->(p:Weakness) RETURN DISTINCT p.id AS parent_cwe")
add("relation", "CWE-79 的名称是什么？",
    "MATCH (w:Weakness {id:'CWE-79'}) RETURN w.name AS cwe_name")
add("relation", "CWE-89 的名称是什么？",
    "MATCH (w:Weakness {id:'CWE-89'}) RETURN w.name AS cwe_name")
add("relation", "CWE-79 有哪些直接子类？（列出前 5 个）",
    "MATCH (c:Weakness)-[:CHILD_OF]->(w:Weakness {id:'CWE-79'}) RETURN c.id AS child_cwe LIMIT 5")
add("relation", "CWE-79 有多少个直接子类？",
    "MATCH (c:Weakness)-[:CHILD_OF]->(w:Weakness {id:'CWE-79'}) RETURN COUNT(c) AS child_count")
add("relation", "CWE-74 有多少个直接子类？",
    "MATCH (c:Weakness)-[:CHILD_OF]->(w:Weakness {id:'CWE-74'}) RETURN COUNT(c) AS child_count")
add("relation", "CVE-2024-0193 的参考链接分别来自哪些主机？（列出前 5 个）",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'})-[:HAS_REFERENCE]->(r:Reference) RETURN r.host AS host LIMIT 5")
add("relation", "哪些产品的名称里包含 windows_10？（列出前 5 个）",
    "MATCH (p:Product) WHERE p.name CONTAINS 'windows_10' RETURN p.id AS product LIMIT 5")
add("relation", "CVE-2024-0193 的描述的前半部分讲了什么？（返回描述）",
    "MATCH (v:Vulnerability {id:'CVE-2024-0193'}) RETURN v.description AS description")
add("relation", "CWE-79 的父类 CWE 的名称是什么？",
    "MATCH (w:Weakness {id:'CWE-79'})-[:CHILD_OF]->(p:Weakness) RETURN DISTINCT p.name AS parent_name")
add("relation", "CWE-79 的父类是哪个 CWE，名称是什么？",
    "MATCH (w:Weakness {id:'CWE-79'})-[:CHILD_OF]->(p:Weakness) RETURN DISTINCT p.id AS parent_cwe, p.name AS parent_name")

# ---------------- C. 聚合（16） ----------------
add("aggregate", "一共有多少个漏洞（CVE）？",
    "MATCH (v:Vulnerability) RETURN COUNT(v) AS cve_count")
add("aggregate", "一共有多少个厂商？",
    "MATCH (v:Vendor) RETURN COUNT(v) AS vendor_count")
add("aggregate", "一共有多少个产品？",
    "MATCH (v:Product) RETURN COUNT(v) AS product_count")
add("aggregate", "一共有多少个 CWE 弱点？",
    "MATCH (v:Weakness) RETURN COUNT(v) AS cwe_count")
add("aggregate", "一共有多少个参考链接节点？",
    "MATCH (v:Reference) RETURN COUNT(v) AS ref_count")
add("aggregate", "严重等级为 CRITICAL 的漏洞有多少个？",
    "MATCH (v:Vulnerability) WHERE v.cvss_severity='CRITICAL' RETURN COUNT(v) AS cve_count")
add("aggregate", "严重等级为 HIGH 的漏洞有多少个？",
    "MATCH (v:Vulnerability) WHERE v.cvss_severity='HIGH' RETURN COUNT(v) AS cve_count")
add("aggregate", "所有漏洞的平均 CVSS 分数是多少？",
    "MATCH (v:Vulnerability) RETURN AVG(v.cvss_score) AS avg_score")
add("aggregate", "漏洞数量最多的前 5 个厂商是哪些？",
    "MATCH (v:Vulnerability)-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor) RETURN ven.id AS vendor, COUNT(DISTINCT v) AS cve_count ORDER BY cve_count DESC LIMIT 5")
add("aggregate", "漏洞数量最多的前 10 个厂商是哪些？",
    "MATCH (v:Vulnerability)-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor) RETURN ven.id AS vendor, COUNT(DISTINCT v) AS cve_count ORDER BY cve_count DESC LIMIT 10")
add("aggregate", "关联漏洞最多的前 5 个 CWE 是哪些？",
    "MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness) RETURN w.id AS cwe, COUNT(v) AS cve_count ORDER BY cve_count DESC LIMIT 5")
add("aggregate", "哪个 CWE 关联的漏洞最多？",
    "MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:Weakness) RETURN w.id AS cwe, COUNT(v) AS cve_count ORDER BY cve_count DESC LIMIT 1")
add("aggregate", "影响产品数量最多的前 5 个漏洞是哪些？",
    "MATCH (v:Vulnerability) RETURN v.id AS cve, v.n_products AS product_count ORDER BY product_count DESC LIMIT 5")
add("aggregate", "CVSS 分数大于等于 9 的漏洞有多少个？",
    "MATCH (v:Vulnerability) WHERE v.cvss_score >= 9 RETURN COUNT(v) AS cve_count")
add("aggregate", "每个严重等级分别有多少个漏洞？",
    "MATCH (v:Vulnerability) RETURN v.cvss_severity AS severity, COUNT(v) AS cve_count ORDER BY cve_count DESC")
add("aggregate", "攻击向量为 NETWORK 的漏洞有多少个？",
    "MATCH (v:Vulnerability) WHERE v.attack_vector='NETWORK' RETURN COUNT(v) AS cve_count")

# ---------------- D. 多跳（14） ----------------
add("multihop", "微软（microsoft）有多少个 CRITICAL 级别的漏洞？",
    "MATCH (p:Product)-[:BELONGS_TO]->(ven:Vendor {id:'microsoft'}), (v:Vulnerability)-[:AFFECTS]->(p) WHERE v.cvss_severity='CRITICAL' RETURN COUNT(DISTINCT v) AS cve_count")
add("multihop", "linux 厂商的漏洞有多少个？",
    "MATCH (p:Product)-[:BELONGS_TO]->(ven:Vendor {id:'linux'}), (v:Vulnerability)-[:AFFECTS]->(p) RETURN COUNT(DISTINCT v) AS cve_count")
add("multihop", "哪个厂商的 CRITICAL 漏洞最多？",
    "MATCH (v:Vulnerability)-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor) WHERE v.cvss_severity='CRITICAL' RETURN ven.id AS vendor, COUNT(DISTINCT v) AS critical_count ORDER BY critical_count DESC LIMIT 1")
add("multihop", "哪些厂商的漏洞关联了 CWE-79？（列出前 10 个厂商）",
    "MATCH (w:Weakness {id:'CWE-79'})<-[:HAS_WEAKNESS]-(v:Vulnerability)-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor) RETURN ven.id AS vendor, COUNT(DISTINCT v) AS cve_count ORDER BY cve_count DESC LIMIT 10")
add("multihop", "CVE-2024-0158 影响了哪些厂商的产品？（列出前 5 个厂商）",
    "MATCH (v:Vulnerability {id:'CVE-2024-0158'})-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor) RETURN DISTINCT ven.id AS vendor LIMIT 5")
add("multihop", "CVE-2024-0158 影响了多少家厂商？",
    "MATCH (v:Vulnerability {id:'CVE-2024-0158'})-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor) RETURN COUNT(DISTINCT ven) AS vendor_count")
add("multihop", "microsoft 的产品中，受影响漏洞 CVSS 分数最高的是哪个漏洞？",
    "MATCH (v:Vulnerability)-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor {id:'microsoft'}) RETURN v.id AS cve, v.cvss_score AS score ORDER BY score DESC LIMIT 1")
add("multihop", "同时关联了 CWE-79 和 CWE-89 的漏洞有多少个？",
    "MATCH (w:Weakness {id:'CWE-79'})<-[:HAS_WEAKNESS]-(v:Vulnerability)-[:HAS_WEAKNESS]->(w2:Weakness {id:'CWE-89'}) RETURN COUNT(DISTINCT v) AS cve_count")
add("multihop", "父类是 CWE-74 的 CWE 一共有多少个？",
    "MATCH (w:Weakness)-[:CHILD_OF]->(p:Weakness {id:'CWE-74'}) RETURN COUNT(DISTINCT w) AS cwe_count")
add("multihop", "影响产品数量超过 100 的漏洞有多少个？",
    "MATCH (v:Vulnerability) WHERE v.n_products > 100 RETURN COUNT(v) AS cve_count")
add("multihop", "linux 厂商产品中严重等级为 CRITICAL 的漏洞有多少个？",
    "MATCH (v:Vulnerability)-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor {id:'linux'}) WHERE v.cvss_severity='CRITICAL' RETURN COUNT(DISTINCT v) AS cve_count")
add("multihop", "哪些厂商的产品同时受 CVE-2024-0158 和 CVE-2024-52541 影响？（列出厂商）",
    "MATCH (v:Vulnerability {id:'CVE-2024-0158'})-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor), (v2:Vulnerability {id:'CVE-2024-52541'})-[:AFFECTS]->(p2:Product)-[:BELONGS_TO]->(ven) RETURN DISTINCT ven.id AS vendor LIMIT 5")
add("multihop", "参考链接数量最多的 5 个漏洞是哪些？",
    "MATCH (v:Vulnerability) RETURN v.id AS cve, v.n_references AS ref_count ORDER BY ref_count DESC LIMIT 5")
add("multihop", "哪些厂商的 CVSS 分数 >= 9 的漏洞数量最多？（前 5 个）",
    "MATCH (v:Vulnerability)-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor) WHERE v.cvss_score >= 9 RETURN ven.id AS vendor, COUNT(DISTINCT v) AS cve_count ORDER BY cve_count DESC LIMIT 5")


if __name__ == "__main__":
    with io.open(OUT, "w", encoding="utf-8") as f:
        json.dump(Q, f, ensure_ascii=False, indent=1)
    from collections import Counter
    print("wrote", len(Q), Counter(x["kind"] for x in Q), "->", OUT)
