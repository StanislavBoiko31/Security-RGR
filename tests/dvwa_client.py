"""Допоміжний клієнт для стенда DVWA (лише 127.0.0.1)."""
from __future__ import annotations

import re

import requests

BASE = "http://127.0.0.1:8080"   # лише локальний стенд
assert BASE.startswith("http://127.0.0.1"), "ціль — тільки петльовий інтерфейс"

_TOKEN = re.compile(r"name=['\"]user_token['\"] value=['\"]([0-9a-f]+)['\"]")


def token(html: str) -> str:
    m = _TOKEN.search(html)
    return m.group(1) if m else ""


def session(security: str = "low") -> requests.Session:
    """Автентифікована сесія admin/password із заданим рівнем захищеності."""
    s = requests.Session()
    r = s.get(f"{BASE}/login.php", timeout=5)
    s.post(f"{BASE}/login.php", timeout=5, data={
        "username": "admin", "password": "password",
        "Login": "Login", "user_token": token(r.text)})
    s.cookies.set("security", security, domain="127.0.0.1")
    r = s.get(f"{BASE}/security.php", timeout=5)
    s.post(f"{BASE}/security.php", timeout=5, data={
        "security": security, "seclev_submit": "Submit",
        "user_token": token(r.text)})
    return s
