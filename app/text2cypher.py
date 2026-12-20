# -*- coding: utf-8 -*-
"""自然语言 → Cypher：Schema 感知 Prompt + 只读校验 + 错误反馈重试。

同时提供"问题理解"：让大模型先抽取实体与意图（实体识别）。
"""
import json
import re

import llm
from schema_text import SCHEMA_TEXT

SYSTEM = "你是 TuGraph 图数据库的 Cypher 专家。只输出一条 Cypher 语句，不要解释，不要 Markdown 代码块。"

FORBIDDEN = re.compile(r"\b(CREATE|MERGE|SET|DELETE|REMOVE|DROP|CALL|LOAD|FOREACH|ALTER)\b", re.I)

PROMPT = """根据下面的图数据库 Schema，把用户的自然语言问题翻译成一条 Cypher 查询。

{schema}

要求：
- 只返回 Cypher 语句本身（不要 ``` 代码块，不要解释）；
- 名称必须用 id 精确匹配，例如 Vendor {{id:'microsoft'}}、Weakness {{id:'CWE-79'}}；
- 结果列用 AS 起有意义的别名；
- 只读查询。

{history}问题：{question}
"""

UNDERSTAND_PROMPT = """你是网络安全分析助手。从用户的问题中抽取该问题涉及的实体与查询意图，**只输出 JSON**。

输出 JSON 格式：
{{"intent": "一句话意图", "cves": ["CVE-..."], "vendors": ["厂商 slug"], "products": ["产品"],
  "cwes": ["CWE-xx"], "severity": "CRITICAL|HIGH|MEDIUM|LOW|无", "stats": true或false}}

说明：
- vendors 用英文小写 slug，例如 微软→microsoft、思科→cisco、谷歌→google、苹果→apple、甲骨文→oracle、红帽→redhat；
- cwes 只写编号，例如 CWE-79；
- 如果问题是在问统计/排名/数量，stats 设为 true；
- 不涉及的字段给空数组/空字符串。

用户问题：{question}
"""


def sanitize(cypher):
    if not cypher:
        return ""
    s = cypher.strip()
    s = re.sub(r"^```(?:cypher|sql)?", "", s).strip()
    s = re.sub(r"```$", "", s).strip()
    s = re.sub(r"^(Cypher|查询语句|语句|cql)[:：]\s*", "", s, flags=re.I)
    # 只取第一条语句
    if ";" in s:
        s = s.split(";")[0].strip()
    return s


def is_readonly(cypher):
    return bool(cypher) and not FORBIDDEN.search(cypher)


def understand(question):
    """LLM 实体识别 + 意图抽取。返回 dict（失败时给空结构）。"""
    try:
        raw = llm.chat([
            {"role": "system", "content": "你是网络安全分析助手，只输出 JSON。"},
            {"role": "user", "content": UNDERSTAND_PROMPT.format(question=question)},
        ], temperature=0, max_tokens=300)
    except Exception as e:
        return {"intent": "unknown", "cves": [], "vendors": [], "products": [],
                "cwes": [], "severity": "", "stats": False, "error": str(e)[:200]}
    text = raw.strip()
    text = re.sub(r"^```(?:json)?", "", text).strip()
    text = re.sub(r"```$", "", text).strip()
    try:
        data = json.loads(text)
    except Exception:
        m = re.search(r"\{.*\}", text, re.S)
        data = {}
        if m:
            try:
                data = json.loads(m.group(0))
            except Exception:
                data = {}
    for k in ("cves", "vendors", "products", "cwes"):
        if not isinstance(data.get(k), list):
            data[k] = []
    data.setdefault("intent", "")
    data.setdefault("severity", "")
    data.setdefault("stats", False)
    return data


def generate(question, entities=None, history=None, error=None, with_schema=True,
             temperature=0.0):
    """生成 Cypher。history 是 [(question, answer/citation), ...] 的简短文本。"""
    hist = ""
    if history:
        lines = []
        for q, a in history[-3:]:
            lines.append("之前的问题：%s" % q)
            lines.append("之前的回答：%s" % (a or "")[:220])
        hist = "\n".join(lines) + "\n\n"
    ent = ""
    if entities:
        e = {k: entities.get(k) for k in ("cves", "vendors", "products", "cwes", "severity") if entities.get(k)}
        if e:
            ent = "已识别实体：" + json.dumps(e, ensure_ascii=False) + "\n"
    prompt = PROMPT.format(schema=SCHEMA_TEXT if with_schema else "（未提供 Schema）",
                           history=hist + ent, question=question)
    msgs = [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": prompt}]
    if error:
        msgs.append({"role": "assistant", "content": error.get("cypher", "")})
        msgs.append({"role": "user", "content": "上面的 Cypher 执行出错：%s\n请修正后重新给出一条只读 Cypher。" % error.get("message", "")[:300]})
    raw = llm.chat(msgs, temperature=temperature, max_tokens=500)
    return sanitize(raw)
