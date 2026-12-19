"""Створення/скидання бази DVWA через setup.php (лише 127.0.0.1)."""
import re, sys
import requests
BASE = "http://127.0.0.1:8080"
s = requests.Session()
r = s.get(f"{BASE}/setup.php", timeout=10)
tok = re.search(r"user_token' value='([0-9a-f]+)'", r.text)
r = s.post(f"{BASE}/setup.php", timeout=30, data={
    "create_db": "Create / Reset Database",
    "user_token": tok.group(1) if tok else ""})
ok = "Setup successful" in r.text or "successfully" in r.text
print("База DVWA створена" if ok else "Помилка створення бази")
sys.exit(0 if ok else 1)
