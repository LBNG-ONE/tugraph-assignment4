# -*- coding: utf-8 -*-
"""无状态 Token（HMAC-SHA256 签名）+ 角色权限。"""
import base64
import hashlib
import hmac
import json
import time

from config import SECRET

TOKEN_TTL = 12 * 3600


def _b64(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_token(user, role):
    payload = {"u": user, "r": role, "exp": int(time.time()) + TOKEN_TTL}
    raw = _b64(json.dumps(payload).encode())
    sig = _b64(hmac.new(SECRET.encode(), raw.encode(), hashlib.sha256).digest())
    return raw + "." + sig


def verify_token(token):
    if not token or "." not in token:
        return None
    raw, sig = token.split(".", 1)
    expect = _b64(hmac.new(SECRET.encode(), raw.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expect):
        return None
    try:
        payload = json.loads(_unb64(raw))
    except Exception:
        return None
    if payload.get("exp", 0) < time.time():
        return None
    return payload


# 角色能力表
ROLE_CAPS = {
    "analyst": ["ask", "search", "stats", "cypher_read"],
    "maintainer": ["ask", "search", "stats", "cypher_read", "maintain", "changelog"],
    "admin": ["ask", "search", "stats", "cypher_read", "maintain", "changelog", "admin"],
}


def can(role, cap):
    return cap in ROLE_CAPS.get(role, [])
