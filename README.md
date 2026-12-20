# 实验四 · 基于安全漏洞知识图谱的智能分析与问答系统

> 专业综合实践 · **作业 4**（综合大作业，15 分）
> TuGraph 4.5.2 + DeepSeek `deepseek-chat` + GraphRAG
> 数据集：NVD CVE 2.0（2024 年度，NIST）· 39,393 条记录 → 38,524 有效 CVE
> 图谱：**129,622 节点 / 260,257 条边**（5 类点 · 5 类边）
> Text2Cypher：**严格 EX 75.00% · 宽松 EX 95.00%**（60 条测试集）
> 场景约束：**3 项**（B 动态知识图谱 · C 对话式工作台 · D 多角色协同）

---

## 一、一句话介绍

以 NVD CVE 漏洞数据为源，用 TuGraph 构建 **CVE → 产品 → 厂商 / CWE 弱点 / 参考证据** 的安全漏洞知识图谱，
并实现「自然语言 → 实体识别 → Schema 感知 Text2Cypher → 图谱检索 → 带证据溯源的 GraphRAG 答案」
的前后端一体化系统。

📄 **完整报告：[`docs/实验四报告.md`](docs/实验四报告.md)**（19 张截图）

---

## 二、核心数据

| 指标 | 值 |
|---|---:|
| 原始 CVE / 剔除 Rejected / 有效 CVE | 39,393 / 869 / **38,524** |
| 顶点类型 | 5（Vulnerability · Vendor · Product · Weakness · Reference） |
| 边类型 | 5（AFFECTS · HAS_WEAKNESS · HAS_REFERENCE · BELONGS_TO · CHILD_OF） |
| 顶点总数 | **129,622** |
| 边总数 | **260,257** |
| 导入耗时 | **1.6 秒**（lgraph_import 在线全量） |
| 平均 CVSS | 6.80 |
| 严重等级 | CRITICAL 4,867 · HIGH 13,432 · MEDIUM 18,950 · LOW 809 |
| 测试集 | **60 条**（single 16 / relation 14 / aggregate 16 / multihop 14） |
| Text2Cypher 严格 EX / 宽松 EX | **75.00% / 95.00%** |

图谱规模：

| 顶点 | 数量 | | 边 | 数量 |
|---|---:|---|---|---:|
| Vulnerability | 38,524 | | AFFECTS | 112,334 |
| Reference | 73,920 | | HAS_REFERENCE | 94,842 |
| Product | 11,991 | | HAS_WEAKNESS | 40,466 |
| Vendor | 4,624 | | BELONGS_TO | 11,991 |
| Weakness | 563 | | CHILD_OF | 624 |

---

## 三、快速开始

```bash
# 1) .env（从 .env.example 复制，填 DEEPSEEK_API_KEY 和 TUGRAPH_PASSWORD）
cp .env.example .env

# 2) 依赖
pip install fastapi uvicorn

# 3) 数据 & 导入（需 TuGraph 4.5.2 + 子图 cve_kg + WSL 路径 /mnt/d/...）
python pipeline/prep_nvd.py
python pipeline/build_import_config.py
# lgraph_import --online true --online_type 1 -c pipeline/import_config.json -r http://127.0.0.1:7070 -u admin -p $TUGRAPH_PASSWORD -g cve_kg --overwrite true --verbose 1

# 4) 启动
python -m uvicorn app.main:app --host 127.0.0.1 --port 8010
# 浏览器打开  http://127.0.0.1:8010/

# 5) 评测
python pipeline/make_testset.py
python pipeline/eval_text2cypher.py
python pipeline/relaxed_metric.py
```

### 演示账号（系统内置，仅用于演示）

| 账号 | 密码 | 角色 | 能力 |
|---|---|---|---|
| `analyst` | `analyst123` | 安全分析师 | 问答 · 检索 · 统计 · 只读 Cypher |
| `maintainer` | `maint123` | 知识维护员 | + 知识维护 / 变更日志 |
| `admin` | `admin123` | 系统管理员 | + 用户管理 |

> 这三个是演示账号，与图数据库无关；**TuGraph 的密码写在本地 `.env`，不在仓库中**。

---

## 四、仓库结构

```
tugraph-assignment4/
├── README.md
├── .env.example                   配置模板（.env 已被 .gitignore 忽略）
├── docs/实验四报告.md              完整报告（19 张截图）
├── app/
│   ├── main.py                    FastAPI 后端（14 个接口 + 静态前端）
│   ├── graphrag.py                GraphRAG：问题理解 → Text2Cypher → 检索 → 证据 → 答案
│   ├── text2cypher.py             实体识别 / Schema 感知生成 / 只读校验
│   ├── schema_text.py             给 LLM 的 Schema 文本（含 TuGraph 限制）
│   ├── maintain.py                场景 B：CVE 的 ADD / UPDATE / DELETE
│   ├── auth.py                    场景 D：HMAC Token + 角色能力表
│   ├── db.py                      SQLite：用户 / 会话 / 消息 / 变更日志
│   ├── config.py · llm.py · tgraph.py
│   └── static/index.html · app.js · style.css    前端单页
├── pipeline/
│   ├── prep_nvd.py                NVD JSON → 10 个图谱 CSV + build_stats.json
│   ├── build_import_config.py     lgraph_import 的 import_config.json 生成
│   ├── make_testset.py            60 条测试集（含金标准 Cypher）
│   ├── eval_text2cypher.py        严格 EX 评测
│   ├── relaxed_metric.py          宽松 EX 评测
│   └── import_config.json
├── data/eval/                     测试集 + 评测结果
└── screenshots/                   19 张截图
```

---

## 五、功能与场景约束

| 课件要求 | 实现 |
|---|---|
| 领域知识图谱（Schema / 抽取 / 融合 / 校验） | 5 类顶点 5 类边；NVD → CPE 解析 / CWE 层级 / 参考链接；去重与计数校验 |
| TuGraph 图存储与知识检索 | `cve_kg` 子图；12+ 典型 Cypher、6 条多跳、子图可视化 |
| 大模型 + 实体识别 + Text2Cypher | LLM 实体识别 JSON；Schema 感知 Prompt；只读校验；错误重试 |
| 图谱知识检索（实体、关系、路径、子图、证据） | 证据卡片（CVE 原文 + 官方链接）；1–2 跳子图 |
| GraphRAG（上下文组织、答案生成、证据溯源） | 结构化结果 + 证据原文 → `[CVE-…]`/`[CWE-…]` 引用答案 |
| 前后端一体化 | FastAPI 14 接口 + 原生 JS 单页（登录 / 对话 / 检索 / 统计 / 维护 / 管理） |
| **场景 B 动态知识图谱** | 维护接口 add/update/delete + changelog；演示 CVE-2025-0001 增量写入→更新→删除 |
| **场景 C 对话式工作台** | 多轮会话、历史、证据面板、关联图谱、检索过程 |
| **场景 D 多角色协同** | analyst / maintainer / admin + 能力表；越权 403 |

---

## 六、安全说明

- 仓库中**不含任何密钥或口令**：`.env` 在 `.gitignore` 中；`.env.example` 只有占位符；
- 文档与截图中的密码/密钥均为 `******` / `sk-****…0a01` 脱敏形式；
- 三个演示账号为系统内置演示用的本地账号（非敏感），写在本 README 便于测试；
- TuGraph 管理员密码来自本机 `.env` 的 `TUGRAPH_PASSWORD`，未进入仓库。

---

## 七、数据来源与许可

- NVD CVE 2.0（2024 年度）：<https://nvd.nist.gov/vuln/data-feeds>（美国 NIST 公开数据）
- MITRE CWE Catalog：<https://cwe.mitre.org/data/xml/cwec_latest.xml.zip>
- 课件参考选题：网络安全 —— 基于安全漏洞知识图谱的智能分析与问答系统
