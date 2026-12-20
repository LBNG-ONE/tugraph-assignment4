# -*- coding: utf-8 -*-
"""CVE 知识图谱的 Schema 描述（供 Text2Cypher 的 Schema 感知 Prompt 使用）。"""

SCHEMA_TEXT = """图数据库：TuGraph，Cypher 方言（openCypher 子集）。

## 顶点标签与属性

- Vulnerability  漏洞（CVE）  id='CVE-2024-0193', description, published, last_modified,
                  vuln_status, cvss_version, cvss_score, cvss_severity, cvss_vector,
                  attack_vector, attack_complexity, privileges_required, user_interaction,
                  confidentiality_impact, integrity_impact, availability_impact, scope,
                  n_products, n_weaknesses, n_references
- Vendor         厂商          id='microsoft', name
- Product        产品/组件     id='microsoft:windows_10', name='windows_10', vendor='microsoft'
- Weakness       CWE 弱点      id='CWE-79', name, abstraction, description
- Reference      参考链接      id='https://...', host, is_patch (0/1)

## 边类型与方向

- (Vulnerability)-[:AFFECTS {version, part, start_incl, start_excl, end_incl, end_excl}]->(Product)
- (Vulnerability)-[:HAS_WEAKNESS]->(Weakness)
- (Vulnerability)-[:HAS_REFERENCE {tags}]->(Reference)
- (Product)-[:BELONGS_TO]->(Vendor)
- (Weakness)-[:CHILD_OF]->(Weakness)           CWE 父子层级（子 -> 父）

## 取值约定（非常重要）

- Vulnerability.id 形如 'CVE-2024-0193'（CVE 编号，区分大小写）
- Weakness.id 形如 'CWE-79'（CWE 编号）
- Vendor.id 是小写英文 slug，如 'microsoft'、'cisco'、'linux'、'qualcomm'、'adobe'、'samsung'、
  'juniper'、'oracle'、'google'、'apple'、'intel'、'redhat'、'ibm'、'sap'
- Product.id = vendor + ':' + product，例如 'microsoft:windows_10'、'cisco:ios'
- cvss_severity 取值：'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE'
- attack_vector 取值：'NETWORK' | 'ADJACENT_NETWORK' | 'LOCAL' | 'PHYSICAL'
- part 取值：'a'(应用) | 'o'(操作系统) | 'h'(硬件)
- 关系方向只能按上面的写法，不能反向

## 常用写法

- 按 id 找单个 CVE：MATCH (v:Vulnerability {id:'CVE-2024-0193'}) RETURN v.description, v.cvss_score
- 厂商 -> 产品 -> 漏洞（两跳）：
  MATCH (p:Product)-[:BELONGS_TO]->(ven:Vendor {id:'microsoft'}),
        (v:Vulnerability)-[:AFFECTS]->(p)
  RETURN v.id AS cve, v.cvss_score AS score ORDER BY score DESC LIMIT 10
- 漏洞 -> CWE：
  MATCH (v:Vulnerability {id:'CVE-2024-0193'})-[:HAS_WEAKNESS]->(w:Weakness)
  RETURN w.id AS cwe, w.name AS name
- 聚合：MATCH (v:Vulnerability) WHERE v.cvss_severity='CRITICAL' RETURN COUNT(v) AS n
- CWE 层级：MATCH (w:Weakness {id:'CWE-79'})-[:CHILD_OF*1..3]->(p:Weakness) RETURN p.id, p.name

注意（TuGraph 的实际限制，务必遵守）：
1. 只允许只读查询（MATCH/WHERE/RETURN/ORDER BY/LIMIT/COUNT/…），禁止 CREATE/MERGE/SET/DELETE/REMOVE/DROP/CALL
2. 只能写一个 MATCH 子句，且用一个**连续的路径模式**把节点连起来。
   正确示例：MATCH (w:Weakness {id:'CWE-79'})<-[:HAS_WEAKNESS]-(v:Vulnerability)-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor)
             RETURN ven.id AS vendor, COUNT(DISTINCT v) AS cve_count ORDER BY cve_count DESC LIMIT 10
   错误：写两个 MATCH 子句（报 AddClause not implemented），或用逗号并列两个模式（TuGraph 会非常慢甚至超时）。
3. 从选择性最强的节点开始（如 {id:'CWE-79'}、{id:'CVE-2024-0193'}），沿边方向走。
4. 不支持 LIMIT 参数占位，请直接写数字。
5. 结果的列用 AS 取有意义的名字。
"""

EXAMPLE_QA = [
    ("CVE-2024-0193 的 CVSS 分数和严重等级是什么？",
     "MATCH (v:Vulnerability {id:'CVE-2024-0193'}) RETURN v.cvss_score AS score, v.cvss_severity AS severity"),
    ("微软有多少个严重级别为 CRITICAL 的漏洞？",
     "MATCH (p:Product)-[:BELONGS_TO]->(ven:Vendor {id:'microsoft'}), "
     "(v:Vulnerability)-[:AFFECTS]->(p) WHERE v.cvss_severity='CRITICAL' "
     "RETURN COUNT(DISTINCT v) AS n"),
    ("漏洞数量最多的前 10 个厂商是哪些？",
     "MATCH (v:Vulnerability)-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor) "
     "RETURN ven.id AS vendor, COUNT(DISTINCT v) AS cve_count "
     "ORDER BY cve_count DESC LIMIT 10"),
    ("CWE-79 属于哪类 CWE（其父类）？",
     "MATCH (w:Weakness {id:'CWE-79'})-[:CHILD_OF]->(p:Weakness) "
     "RETURN p.id AS parent, p.name AS name"),
]
