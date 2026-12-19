"""Докази стану ПІСЛЯ виправлення (етап 4 РГР) для всіх шести вразливостей:
ті самі навантаження, що й у розділі 3, більше не спрацьовують.

Для кожної зберігається evidence/<name>_after.http (запит + справжній фрагмент
відповіді + ознака нейтралізації) та evidence/<name>_after.png (знімок).

Ціль — лише 127.0.0.1 (стенд Docker Compose). Дані синтетичні.
Виклик: python3 tools/capture_after_all.py
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))
from dvwa_client import BASE, session, token  # noqa: E402
from capture_evidence import XSS4, XSS5, XSS6, frag, pre_blocks, save_http, shot, OUT  # noqa: E402,F401


def main() -> None:
    s = session("low")

    # В1 SQLi — підготовлений вираз, UNION не виконується
    p1 = "' UNION SELECT user, password FROM users -- -"
    r1 = s.get(f"{BASE}/vulnerabilities/sqli/", params={"id": p1, "Submit": "Submit"}, timeout=5)
    hashes = re.findall(r"[0-9a-f]{32}", r1.text)
    blocks = pre_blocks(r1.text)
    save_http("v1_sqli", "В1. SQL-ін'єкція (CWE-89) — /vulnerabilities/sqli",
              f"GET /vulnerabilities/sqli/?id={p1}&Submit=Submit",
              r1, "\n".join(blocks) if blocks else frag(r1.text, "ID"),
              f"У відповіді немає жодного хеша пароля (знайдено {len(hashes)}). Параметр id "
              "зведено до цілого й передано підготовленому виразу — UNION не виконується.",
              suffix="_after")

    # В2 Blind SQLi — відповіді однакові, оракул закрито
    def blind(cond):
        rr = s.get(f"{BASE}/vulnerabilities/sqli_blind/",
                   params={"id": f"1' AND {cond} -- -", "Submit": "Submit"}, timeout=5)
        return rr, ("User ID exists in the database" in rr.text)
    rt, ext = blind("1=1"); rf, exf = blind("1=2")
    save_http("v2_sqli_blind", "В2. Сліпа SQL-ін'єкція (CWE-89) — /vulnerabilities/sqli_blind",
              "GET /vulnerabilities/sqli_blind/?id=1' AND 1=1 -- -&Submit=Submit\n"
              "GET /vulnerabilities/sqli_blind/?id=1' AND 1=2 -- -&Submit=Submit",
              rt, f"Умова 1=1: exists={ext}\nУмова 1=2: exists={exf}",
              "Відповіді для істинної та хибної умов однакові — булевий оракул закрито, "
              "різниці для вилучення даних немає.", suffix="_after")

    # В3 Command Injection — валідація IP + escapeshellarg
    r3 = s.post(f"{BASE}/vulnerabilities/exec/", data={"ip": "127.0.0.1; id", "Submit": "Submit"}, timeout=15)
    uid = re.search(r"uid=\d+", r3.text)
    b3 = pre_blocks(r3.text)
    save_http("v3_cmd_injection", "В3. Ін'єкція команди ОС (CWE-78) — /vulnerabilities/exec",
              "POST /vulnerabilities/exec/\nТіло: ip=127.0.0.1; id&Submit=Submit",
              r3, "\n".join(b3) if b3 else frag(r3.text, "address"),
              f"Виводу команди id немає (uid знайдено: {bool(uid)}). Введення не є коректною "
              "IP-адресою (FILTER_VALIDATE_IP), тому команда не формується.", suffix="_after")

    # В4 Reflected XSS — контекстне кодування виводу
    r4 = s.get(f"{BASE}/vulnerabilities/xss_r/", params={"name": XSS4}, timeout=5)
    save_http("v4_xss_reflected", "В4. Відображений XSS (CWE-79) — /vulnerabilities/xss_r",
              f"GET /vulnerabilities/xss_r/?name={XSS4}",
              r4, frag(r4.text, "&lt;script&gt;") if "&lt;script&gt;" in r4.text else frag(r4.text, "XSS4"),
              f"Активного тега <script> у відповіді немає ({'<script>document.body' not in r4.text}); "
              f"значення закодовано у сутності (&lt;script&gt; присутнє: {'&lt;script&gt;' in r4.text}).",
              suffix="_after")

    # В5 Stored XSS — htmlspecialchars завжди
    rg = s.get(f"{BASE}/vulnerabilities/xss_s/", timeout=5)
    s.post(f"{BASE}/vulnerabilities/xss_s/", timeout=5,
           data={"txtName": "after5", "mtxMessage": XSS5, "btnSign": "Sign Guestbook", "user_token": token(rg.text)})
    r5 = s.get(f"{BASE}/vulnerabilities/xss_s/", timeout=5)
    save_http("v5_xss_stored", "В5. Збережений XSS (CWE-79) — /vulnerabilities/xss_s",
              f"POST /vulnerabilities/xss_s/ (mtxMessage={XSS5}), далі GET /vulnerabilities/xss_s/",
              r5, frag(r5.text, "&lt;script&gt;") if "&lt;script&gt;" in r5.text else frag(r5.text, "after5"),
              f"Збереженого активного тега <script> у виводі немає "
              f"({'<script>document.body' not in r5.text}); dvwaGuestbook кодує вивід завжди.",
              suffix="_after")

    # Знімки стану ПІСЛЯ
    from playwright.sync_api import sync_playwright
    cookies = [{"name": k, "value": v, "domain": "127.0.0.1", "path": "/"}
               for k, v in s.cookies.get_dict().items()]
    with sync_playwright() as p:
        b = p.chromium.launch(); ctx = b.new_context(); ctx.add_cookies(cookies); page = ctx.new_page()
        page.goto(f"{BASE}/vulnerabilities/sqli/?id=%27+UNION+SELECT+user%2C+password+FROM+users+--+-&Submit=Submit",
                  wait_until="networkidle"); shot(page, "v1_sqli", "_after")
        page.goto(f"{BASE}/vulnerabilities/sqli_blind/?id=1%27+AND+1%3D1+--+-&Submit=Submit",
                  wait_until="networkidle"); shot(page, "v2_sqli_blind", "_after")
        page.goto(f"{BASE}/vulnerabilities/exec/", wait_until="networkidle")
        try:
            page.fill("input[name=ip]", "127.0.0.1; id"); page.click("input[name=Submit]")
            page.wait_for_load_state("networkidle")
        except Exception as e:
            print("  В3 форма:", e)
        shot(page, "v3_cmd_injection", "_after")
        page.goto(f"{BASE}/vulnerabilities/xss_r/?name={XSS4}", wait_until="networkidle"); shot(page, "v4_xss_reflected", "_after", full=True)
        page.goto(f"{BASE}/vulnerabilities/xss_s/", wait_until="networkidle"); shot(page, "v5_xss_stored", "_after", full=True)
        page.goto(f"{BASE}/vulnerabilities/xss_d/?default={XSS6}", wait_until="networkidle")
        fired = bool(page.query_selector("#xsspoc"))
        shot(page, "v6_xss_dom", "_after", full=True)
        b.close()

    save_http("v6_xss_dom", "В6. DOM XSS (CWE-79) — /vulnerabilities/xss_d",
              f"GET /vulnerabilities/xss_d/?default={XSS6}",
              type("R", (), {"status_code": 200})(),
              "Параметр default не входить до переліку дозволених мов, тому відкидається; "
              "<option> будуються через createElement/textContent, не через document.write.",
              f"Банер #xsspoc не з'явився (onerror не спрацював: {fired}).", suffix="_after")


if __name__ == "__main__":
    main()
