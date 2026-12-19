"""Регресійні тести РГР (варіант 2, DVWA, профіль «ін'єкції та XSS»).

Кожен тест ВІДТВОРЮЄ корисне навантаження відповідної вразливості й перевіряє,
що ознаки експлуатації БІЛЬШЕ НЕМАЄ. Тому на вразливому коді тест падає (червоний) —
це і є доказ наявності дефекту, — а на виправленому проходить (зелений).

Ціль — лише локальний стенд http://127.0.0.1:8080 (див. dvwa_client.BASE).
Усі дані синтетичні. Запуск: cd tests && PYTHONPATH=. python -m pytest test_regression.py -v
"""
from __future__ import annotations

import re

import pytest
import requests

from dvwa_client import BASE, session, token


# ── В1. SQL-ін'єкція (CWE-89, A03) — /vulnerabilities/sqli ───────────────────

def test_v1_sqli_no_auth_bypass():
    """' OR '1'='1 не повинно повертати більше ніж один рядок на один id."""
    s = session("low")
    r = s.get(f"{BASE}/vulnerabilities/sqli/",
              params={"id": "1' OR '1'='1", "Submit": "Submit"}, timeout=5)
    rows = re.findall(r"First name:", r.text)
    assert len(rows) <= 1, f"ін'єкція повернула {len(rows)} рядків — обхід фільтра за id"


def test_v1_sqli_no_union_password_leak():
    """UNION-ін'єкція не повинна витягувати хеші паролів із таблиці users."""
    s = session("low")
    payload = "' UNION SELECT user, password FROM users -- -"
    r = s.get(f"{BASE}/vulnerabilities/sqli/",
              params={"id": payload, "Submit": "Submit"}, timeout=5)
    assert not re.search(r"[0-9a-f]{32}", r.text), "у відповіді з'явився 32-символьний MD5-хеш пароля"


# ── В2. Сліпа SQL-ін'єкція (CWE-89, A03) — /vulnerabilities/sqli_blind ───────

def _blind_exists(s, cond: str) -> bool:
    """True, якщо застосунок підтверджує істинність умови (сторінка 'exists')."""
    r = s.get(f"{BASE}/vulnerabilities/sqli_blind/",
              params={"id": f"1' AND {cond} -- -", "Submit": "Submit"}, timeout=5)
    return "User ID exists" in r.text


def test_v2_blind_sqli_boolean_oracle_closed():
    """Булевий оракул не повинен розрізняти істинну і хибну умови."""
    s = session("low")
    true_branch = _blind_exists(s, "1=1")
    false_branch = _blind_exists(s, "1=2")
    assert true_branch == false_branch, "відповіді для 1=1 та 1=2 різні — зберігається булевий канал витоку"


# ── В3. Ін'єкція команди ОС (CWE-78, A03) — /vulnerabilities/exec ────────────

def test_v3_command_injection_no_extra_command():
    """'; id' після адреси не повинно виконувати сторонню команду."""
    s = session("low")
    r = s.post(f"{BASE}/vulnerabilities/exec/",
               data={"ip": "127.0.0.1; id", "Submit": "Submit"}, timeout=10)
    assert not re.search(r"uid=\d+.*gid=\d+", r.text), "у відповіді є вивід команди id — виконання сторонньої команди"


def test_v3_command_injection_legit_ping_still_works():
    """Штатна функціональність (ping дозволеної адреси) має зберегтися."""
    s = session("low")
    r = s.post(f"{BASE}/vulnerabilities/exec/",
               data={"ip": "127.0.0.1", "Submit": "Submit"}, timeout=10)
    assert "127.0.0.1" in r.text, "ping легітимної адреси перестав працювати — виправлення зламало маршрут"


# ── В4. Відображений XSS (CWE-79, A03) — /vulnerabilities/xss_r ──────────────

def test_v4_reflected_xss_encoded():
    """<script> у параметрі name має повертатися екранованим."""
    s = session("low")
    r = s.get(f"{BASE}/vulnerabilities/xss_r/",
              params={"name": "<script>alert(1)</script>"}, timeout=5)
    assert "<script>alert(1)</script>" not in r.text, "активний тег <script> повернувся без екранування"
    assert "&lt;script&gt;" in r.text, "значення не закодовано у сутності HTML"


# ── В5. Збережений XSS (CWE-79, A03) — /vulnerabilities/xss_s ────────────────

def test_v5_stored_xss_encoded():
    """Збережений коментар зі <script> має виводитися екранованим."""
    s = session("low")
    r = s.get(f"{BASE}/vulnerabilities/xss_s/", timeout=5)
    marker = "regr5<script>alert(5)</script>"
    s.post(f"{BASE}/vulnerabilities/xss_s/", timeout=5,
           data={"txtName": "regr5", "mtxMessage": marker,
                 "btnSign": "Sign Guestbook", "user_token": token(r.text)})
    r = s.get(f"{BASE}/vulnerabilities/xss_s/", timeout=5)
    assert "<script>alert(5)</script>" not in r.text, "збережений активний тег <script> виводиться без екранування"


# ── В6. DOM XSS (CWE-79, A03) — /vulnerabilities/xss_d ───────────────────────

def test_v6_dom_xss_not_executed():
    """DOM XSS: сценарій із default= не повинен виконуватися у браузері.

    DOM XSS проявляється лише під час виконання JavaScript, тому тест керує
    headless-браузером (Playwright/Chromium), перехоплює виклик alert і
    перевіряє, що навантаження не спрацювало.
    """
    pw = pytest.importorskip("playwright.sync_api")
    s = session("low")
    cookies = [{"name": k, "value": v, "domain": "127.0.0.1", "path": "/"}
               for k, v in s.cookies.get_dict().items()]
    payload = "<img src=x onerror=\"window.__xss6=1\">"
    fired = {"v": False}
    with pw.sync_playwright() as p:
        b = p.chromium.launch()
        ctx = b.new_context()
        ctx.add_cookies(cookies)
        page = ctx.new_page()
        page.on("dialog", lambda d: (fired.__setitem__("v", True), d.dismiss()))
        page.goto(f"{BASE}/vulnerabilities/xss_d/?default={payload}", wait_until="networkidle")
        executed = page.evaluate("() => window.__xss6 === 1") or fired["v"]
        b.close()
    assert not executed, "навантаження DOM XSS виконалося у браузері"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
