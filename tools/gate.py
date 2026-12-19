"""Критерій проходження (quality gate) конвеєра РГР — за підходом ЛР6.

Правило: складання блокується, якщо у ФАЙЛАХ ПРОФІЛЮ аудиту (модулі SQLi,
SQLi Blind, Command Injection, XSS Reflected/Stored/DOM) є знахідка Semgrep
рівня ERROR, яку не внесено до базової лінії протріажованих хибнопозитивних
знахідок (tools/semgrep/gate_baseline.json).

Відсутній або пошкоджений звіт трактується як збій сканера, а не як «0 знахідок»
(fail closed), бо Semgrep у конвеєрі запускається з `|| true`.

Виклик: python tools/gate.py semgrep.json [tools/semgrep/gate_baseline.json]
Код виходу: 0 — пройдено, 1 — заблоковано.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

# Файли профілю варіанта 2 («ін'єкції та XSS», рівень low).
PROFILE_FILES = (
    "vulnerabilities/sqli/source/low.php",
    "vulnerabilities/sqli_blind/source/low.php",
    "vulnerabilities/exec/source/low.php",
    "vulnerabilities/xss_r/source/low.php",
    "vulnerabilities/xss_s/source/low.php",
    "vulnerabilities/xss_d/index.php",
)


def load(path: str) -> dict | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def rule_name(check_id: str) -> str:
    # Локальний запуск дає префікс шляху до правил; беремо останній компонент.
    return check_id.rsplit(".", 1)[-1]


def in_profile(path: str) -> bool:
    p = path.replace("\\", "/")
    return any(p.endswith(f) for f in PROFILE_FILES)


def main() -> int:
    report_path = sys.argv[1] if len(sys.argv) > 1 else "semgrep.json"
    baseline_path = sys.argv[2] if len(sys.argv) > 2 else "tools/semgrep/gate_baseline.json"

    report = load(report_path)
    if report is None or "results" not in report:
        print(f"::error::Quality gate: звіт {report_path} відсутній або пошкоджений — складання заблоковано")
        return 1
    baseline = load(baseline_path) or {"allow": []}
    allowed = {(a["rule"], a["path"]) for a in baseline.get("allow", [])}

    blocking, suppressed = [], []
    for r in report["results"]:
        if r.get("extra", {}).get("severity") != "ERROR" or not in_profile(r["path"]):
            continue
        rule = rule_name(r["check_id"])
        short = next(f for f in PROFILE_FILES if r["path"].replace("\\", "/").endswith(f))
        item = f"{short}:{r['start']['line']}  {rule}"
        (suppressed if (rule, short) in allowed else blocking).append(item)

    print(f"Знахідок ERROR у файлах профілю: {len(blocking) + len(suppressed)} "
          f"(з них у базовій лінії FP: {len(suppressed)})")
    for s in suppressed:
        print(f"  [FP, базова лінія] {s}")
    if blocking:
        for b in blocking:
            print(f"::error::{b}")
        print(f"Quality gate: ЗАБЛОКОВАНО — {len(blocking)} знахідок ERROR у файлах профілю")
        return 1
    print("Quality gate: пройдено")
    return 0


if __name__ == "__main__":
    sys.exit(main())
