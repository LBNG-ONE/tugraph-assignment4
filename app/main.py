# -*- coding: utf-8 -*-
"""作业4 · CVE 知识图谱 + GraphRAG 智能分析系统 · FastAPI 后端。

启动： uvicorn app.main:app --host 127.0.0.1 --port 8010   （在 tugraph-assignment4 目录下）
"""
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from fastapi import FastAPI, HTTPException, Header, Request, Depends  # noqa: E402
from fastapi.responses import FileResponse, JSONResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from pydantic import BaseModel  # noqa: E402

import auth  # noqa: E402
import config  # noqa: E402
import db  # noqa: E402
import graphrag  # noqa: E402
import maintain  # noqa: E402
import text2cypher  # noqa: E402
from tgraph import get_graph, TuGraphError  # noqa: E402

db.init_db()

app = FastAPI(title="CVE 漏洞知识图谱 · GraphRAG 智能分析系统",
              description="TuGraph + 大模型 + GraphRAG（作业4 · 网络安全方向）",
              version="1.0.0")

if os.path.isdir(config.STATIC_DIR):
    app.mount("/static", StaticFiles(directory=config.STATIC_DIR), name="static")


# ------------------------------------------------------------------ models
class LoginReq(BaseModel):
    username: str
    password: str


class AskReq(BaseModel):
    question: str
    session_id: str | None = None


class CypherReq(BaseModel):
    cypher: str


class MaintReq(BaseModel):
    payload: dict


class DeleteReq(BaseModel):
    id: str


class NewUserReq(BaseModel):
    username: str
    password: str
    role: str = "analyst"


# ------------------------------------------------------------------ auth helpers
def user_from_header(authorization: str = Header(default=None)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="未登录")
    payload = auth.verify_token(authorization.split(" ", 1)[1].strip())
    if not payload:
        raise HTTPException(status_code=401, detail="登录已过期，请重新登录")
    return payload


def require(cap):
    def dep(authorization: str = Header(default=None)):
        u = user_from_header(authorization)
        if not auth.can(u["r"], cap):
            raise HTTPException(status_code=403, detail="无权限：%s 角色不能执行 %s" % (u["r"], cap))
        return u
    return dep


# ------------------------------------------------------------------ pages
@app.get("/")
def index():
    p = os.path.join(config.STATIC_DIR, "index.html")
    if not os.path.exists(p):
        return JSONResponse({"msg": "frontend not built"}, status_code=404)
    return FileResponse(p)


# ------------------------------------------------------------------ health / meta
@app.get("/api/health")
def health():
    tg = get_graph()
    try:
        tg.rows("MATCH (n) RETURN COUNT(n) AS c")
        return {"status": "ok", "graph": config.TUGRAPH_GRAPH,
                "llm": config.LLM_MODEL, "llm_key": config.mask(config.DEEPSEEK_API_KEY)}
    except Exception as e:
        raise HTTPException(status_code=503, detail="TuGraph 不可用: %s" % str(e)[:200])


@app.get("/api/meta")
def meta():
    return {"graph": config.TUGRAPH_GRAPH, "llm_model": config.LLM_MODEL,
            "roles": auth.ROLE_CAPS}


# ------------------------------------------------------------------ auth
@app.post("/api/login")
def login(req: LoginReq):
    u = db.check_user(req.username.strip(), req.password)
    if not u:
        raise HTTPException(status_code=401, detail="用户名或密码错误")
    tok = auth.make_token(u["username"], u["role"])
    return {"token": tok, "username": u["username"], "role": u["role"],
            "caps": auth.ROLE_CAPS.get(u["role"], [])}


@app.get("/api/me")
def me(u=Depends(user_from_header)):
    return {"username": u["u"], "role": u["r"]}


# ------------------------------------------------------------------ ask (GraphRAG)
@app.post("/api/ask")
def ask(req: AskReq, u=Depends(require("ask"))):
    q = (req.question or "").strip()
    if not q:
        raise HTTPException(status_code=400, detail="问题为空")
    sid = req.session_id
    if not sid:
        sid = db.new_session(u["u"], q[:40])
    hist = []
    for m in db.get_messages(sid, 20):
        if m["role"] == "user":
            hist.append([m["content"], ""])
        elif m["role"] == "assistant" and hist:
            hist[-1][1] = m["content"]
    try:
        out = graphrag.run(q, history=hist[-3:] if hist else None)
    except Exception as e:
        raise HTTPException(status_code=500, detail="GraphRAG 执行失败: %s" % str(e)[:300])

    db.add_message(sid, "user", q)
    meta = {"cypher": out["cypher"], "evidence": out["evidence"], "subgraph": out["subgraph"],
            "steps": out["steps"], "result": {"ok": out["result"]["ok"],
                                               "count": out["result"]["count"],
                                               "columns": out["result"]["columns"],
                                               "rows": out["result"]["rows"][:50],
                                               "error": out["result"].get("error")}}
    db.add_message(sid, "assistant", out["answer"], meta)
    return {"session_id": sid, **out}


# ------------------------------------------------------------------ cypher
@app.post("/api/cypher")
def run_cypher(req: CypherReq, u=Depends(require("cypher_read"))):
    cy = text2cypher.sanitize(req.cypher)
    if not text2cypher.is_readonly(cy):
        raise HTTPException(status_code=400, detail="只允许只读 Cypher（禁止 CREATE/MERGE/SET/DELETE/CALL 等）")
    tg = get_graph()
    r = tg.query(cy, limit=300)
    if not r["ok"]:
        raise HTTPException(status_code=400, detail=r.get("error", "query failed")[:400])
    return r


# ------------------------------------------------------------------ sessions
@app.get("/api/sessions")
def sessions(u=Depends(require("ask"))):
    return {"sessions": db.list_sessions(u["u"])}


@app.get("/api/sessions/{sid}/messages")
def session_messages(sid: str, u=Depends(require("ask"))):
    return {"messages": db.get_messages(sid, 200)}


@app.delete("/api/sessions/{sid}")
def session_delete(sid: str, u=Depends(require("ask"))):
    db.delete_session(sid)
    return {"ok": True}


# ------------------------------------------------------------------ stats / search
@app.get("/api/stats/overview")
def stats_overview(u=Depends(require("stats"))):
    return maintain.overview()


@app.get("/api/stats/severity")
def stats_severity(u=Depends(require("stats"))):
    return {"rows": maintain.severity_dist()}


@app.get("/api/stats/top-vendors")
def stats_vendors(u=Depends(require("stats"))):
    return {"rows": maintain.top_vendors(15)}


@app.get("/api/stats/top-cwes")
def stats_cwes(u=Depends(require("stats"))):
    return {"rows": maintain.top_cwes(15)}


@app.get("/api/vuln/{cid}")
def vuln_detail(cid: str, u=Depends(require("search"))):
    tg = get_graph()
    r = tg.query("MATCH (v:Vulnerability {id:'%s'}) RETURN v.id AS id, v.description AS description, "
                 "v.cvss_score AS cvss_score, v.cvss_severity AS cvss_severity, v.cvss_vector AS cvss_vector, "
                 "v.published AS published, v.last_modified AS last_modified, v.vuln_status AS vuln_status, "
                 "v.attack_vector AS attack_vector, v.attack_complexity AS attack_complexity, "
                 "v.privileges_required AS privileges_required, v.n_products AS n_products, "
                 "v.n_weaknesses AS n_weaknesses, v.n_references AS n_references LIMIT 1" % maintain.cy(cid))
    if not r["rows"]:
        raise HTTPException(status_code=404, detail="未找到 " + cid)
    v = r["rows"][0]
    w = tg.query("MATCH (v:Vulnerability {id:'%s'})-[:HAS_WEAKNESS]->(w:Weakness) "
                 "RETURN w.id AS id, w.name AS name LIMIT 10" % maintain.cy(cid)).get("rows", [])
    p = tg.query("MATCH (v:Vulnerability {id:'%s'})-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ven:Vendor) "
                 "RETURN p.id AS product, ven.id AS vendor LIMIT 12" % maintain.cy(cid)).get("rows", [])
    ref = tg.query("MATCH (v:Vulnerability {id:'%s'})-[:HAS_REFERENCE]->(r:Reference) "
                   "RETURN r.id AS url, r.host AS host LIMIT 8" % maintain.cy(cid)).get("rows", [])
    return {"vulnerability": v, "weaknesses": w, "products": p, "references": ref}


@app.get("/api/search")
def search(q: str = "", u=Depends(require("search"))):
    q = q.strip()
    if not q:
        return {"results": []}
    tg = get_graph()
    if q.upper().startswith("CVE-"):
        r = tg.query("MATCH (v:Vulnerability) WHERE v.id CONTAINS '%s' "
                     "RETURN v.id AS id, v.cvss_severity AS severity, v.cvss_score AS score, "
                     "v.description AS description LIMIT 20" % maintain.cy(q.upper()))
    elif q.upper().startswith("CWE-"):
        r = tg.query("MATCH (w:Weakness) WHERE w.id CONTAINS '%s' RETURN w.id AS id, w.name AS name LIMIT 20"
                     % maintain.cy(q.upper()))
    else:
        r = tg.query("MATCH (p:Product) WHERE p.name CONTAINS '%s' "
                     "RETURN p.id AS id, p.name AS name, p.vendor AS vendor LIMIT 20" % maintain.cy(q.lower()))
    return {"results": r.get("rows", [])}


# ------------------------------------------------------------------ maintain (B)
@app.post("/api/maintain/cve")
def maintain_upsert(req: MaintReq, u=Depends(require("maintain"))):
    try:
        r = maintain.upsert_cve(req.payload, operator=u["u"])
        return r
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e)[:400])


@app.post("/api/maintain/delete")
def maintain_delete(req: DeleteReq, u=Depends(require("maintain"))):
    try:
        return maintain.delete_cve(req.id, operator=u["u"])
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e)[:400])


@app.get("/api/changelog")
def changelog(u=Depends(require("changelog"))):
    return {"changelog": db.list_changelog(100)}


# ------------------------------------------------------------------ admin (D)
@app.get("/api/admin/users")
def admin_users(u=Depends(require("admin"))):
    return {"users": db.list_users()}


@app.post("/api/admin/users")
def admin_add_user(req: NewUserReq, u=Depends(require("admin"))):
    if req.role not in auth.ROLE_CAPS:
        raise HTTPException(status_code=400, detail="角色只能是 analyst / maintainer / admin")
    try:
        db.add_user(req.username.strip(), req.password, req.role)
    except Exception as e:
        raise HTTPException(status_code=400, detail="创建失败（用户名可能已存在）: %s" % str(e)[:100])
    db.log_change(u["u"], "ADD_USER", req.username, "role=" + req.role)
    return {"ok": True}


@app.delete("/api/admin/users/{username}")
def admin_del_user(username: str, u=Depends(require("admin"))):
    if username == u["u"]:
        raise HTTPException(status_code=400, detail="不能删除当前登录用户")
    db.delete_user(username)
    db.log_change(u["u"], "DEL_USER", username, "")
    return {"ok": True}
