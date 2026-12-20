# -*- coding: utf-8 -*-
"""TuGraph REST 客户端（/login 拿 JWT → /cypher 执行）。"""
import json
import urllib.error
import urllib.request

# 本地 TuGraph 不走系统代理
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

import config


class TuGraphError(Exception):
    pass


class TuGraph:
    def __init__(self, url=None, user=None, password=None, graph=None):
        self.url = (url or config.TUGRAPH_URL).rstrip("/")
        self.user = user or config.TUGRAPH_USER
        self.password = password or config.TUGRAPH_PASSWORD
        self.graph = graph or config.TUGRAPH_GRAPH
        self.jwt = None

    def login(self):
        body = json.dumps({"user": self.user, "password": self.password}).encode("utf-8")
        req = urllib.request.Request(self.url + "/login", data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        with _OPENER.open(req, timeout=30) as r:
            data = json.loads(r.read().decode("utf-8"))
        self.jwt = data.get("jwt") or (data.get("data") or {}).get("jwt")
        if not self.jwt:
            raise TuGraphError("login failed: %s" % str(data)[:200])
        return self.jwt

    def cypher(self, script, graph=None, timeout=300):
        if not self.jwt:
            self.login()
        payload = {"graph": graph or self.graph, "script": script}
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(self.url + "/cypher", data=body, method="POST")
        req.add_header("Content-Type", "application/json; charset=utf-8")
        req.add_header("Authorization", "Bearer " + self.jwt)
        try:
            with _OPENER.open(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return {"error": e.read().decode("utf-8", "ignore"), "http": e.code}

    def rows(self, script, graph=None):
        r = self.cypher(script, graph=graph)
        if "error" in r:
            raise TuGraphError(str(r["error"])[:500])
        return r.get("result", [])

    def query(self, script, graph=None, limit=200):
        """返回 {ok, columns, rows(list of dict), count, error}"""
        r = self.cypher(script, graph=graph)
        if "error" in r:
            return {"ok": False, "error": str(r["error"])[:500], "columns": [], "rows": [], "count": 0}
        header = [h["name"] for h in r.get("header", [])]
        raw = r.get("result", [])
        rows = [dict(zip(header, row)) for row in raw[:limit]]
        return {"ok": True, "columns": header, "rows": rows, "count": len(raw)}


_singleton = {}


def get_graph(graph_name=None):
    key = graph_name or config.TUGRAPH_GRAPH
    tg = _singleton.get(key)
    if tg is None:
        tg = TuGraph(graph=key)
        _singleton[key] = tg
    return tg
