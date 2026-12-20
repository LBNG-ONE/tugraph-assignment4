# -*- coding: utf-8 -*-
"""作业4 系统的配置加载（.env）。"""
import io
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "data")
RUNTIME_DIR = os.path.join(ROOT, "runtime")
STATIC_DIR = os.path.join(ROOT, "app", "static")

os.makedirs(RUNTIME_DIR, exist_ok=True)


def load_env(path=None):
    path = path or os.path.join(ROOT, ".env")
    env = {}
    if os.path.exists(path):
        with io.open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env[k.strip()] = v.strip()
    return env


ENV = load_env()


def get(key, default=""):
    return os.environ.get(key) or ENV.get(key, default)


TUGRAPH_URL = get("TUGRAPH_URL", "http://127.0.0.1:7070")
TUGRAPH_USER = get("TUGRAPH_USER", "admin")
TUGRAPH_PASSWORD = get("TUGRAPH_PASSWORD", "")
TUGRAPH_GRAPH = get("TUGRAPH_GRAPH", "cve_kg")

DEEPSEEK_API_KEY = get("DEEPSEEK_API_KEY", "")
DEEPSEEK_BASE_URL = get("DEEPSEEK_BASE_URL", "https://api.deepseek.com/v1")
LLM_MODEL = get("LLM_MODEL", "deepseek-chat")

SECRET = get("APP_SECRET", "dsh-cve-kg-2026-local-secret")
DB_PATH = os.path.join(RUNTIME_DIR, "app.db")


def mask(key):
    if not key:
        return "(not set)"
    return key[:3] + "*" * max(0, len(key) - 7) + key[-4:]
