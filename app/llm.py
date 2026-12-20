# -*- coding: utf-8 -*-
"""DeepSeek（OpenAI 兼容 Chat Completions）客户端。"""
import json
import random
import time
import urllib.error
import urllib.request

import config

_stats = {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0}


class LLMError(Exception):
    pass


def chat(messages, temperature=0.0, max_tokens=800, retries=4, timeout=120):
    key = config.DEEPSEEK_API_KEY
    if not key:
        raise LLMError("no DEEPSEEK_API_KEY configured")
    url = config.DEEPSEEK_BASE_URL.rstrip("/") + "/chat/completions"
    body = json.dumps({
        "model": config.LLM_MODEL,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }, ensure_ascii=False).encode("utf-8")
    last = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", "Bearer " + key)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read().decode("utf-8"))
            _stats["calls"] += 1
            u = data.get("usage") or {}
            _stats["prompt_tokens"] += u.get("prompt_tokens", 0)
            _stats["completion_tokens"] += u.get("completion_tokens", 0)
            return data["choices"][0]["message"]["content"]
        except urllib.error.HTTPError as e:
            last = "HTTP %s: %s" % (e.code, e.read().decode("utf-8", "ignore")[:200])
            if e.code in (429, 500, 502, 503, 504):
                time.sleep(2 ** attempt + random.random())
                continue
            raise LLMError(last)
        except Exception as e:
            last = str(e)[:200]
            time.sleep(1.5 ** attempt + random.random())
    raise LLMError("llm retries exhausted: %s" % last)


def stats():
    return dict(_stats)


def reset_stats():
    _stats.update(calls=0, prompt_tokens=0, completion_tokens=0)
