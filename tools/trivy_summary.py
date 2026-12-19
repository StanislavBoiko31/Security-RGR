"""Зведення звітів Trivy (reports/trivy/*.json) для підрозділу 2.3 звіту.

Виводить по кожному образу кількість HIGH/CRITICAL (усього і унікальних CVE),
скільки з них мають виправлену версію пакета, та найсерйозніші CVE.
Результат друкується і зберігається в reports/trivy/summary.md.

Виклик: python -I tools/trivy_summary.py [reports/trivy]
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1}


def score(v: dict) -> float:
    best = 0.0
    for src in (v.get("CVSS") or {}).values():
        best = max(best, float(src.get("V3Score") or 0))
    return best


def summarize(path: Path) -> tuple[str, list[str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    image = data.get("ArtifactName", path.stem)
    vulns = []
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            if v.get("Severity") in SEV_ORDER:
                vulns.append(v)
    uniq: dict[str, dict] = {}
    for v in vulns:
        cur = uniq.get(v["VulnerabilityID"])
        if cur is None or SEV_ORDER[v["Severity"]] < SEV_ORDER[cur["Severity"]]:
            uniq[v["VulnerabilityID"]] = v
    crit = sum(1 for v in uniq.values() if v["Severity"] == "CRITICAL")
    high = sum(1 for v in uniq.values() if v["Severity"] == "HIGH")
    fixable = sum(1 for v in uniq.values() if v.get("FixedVersion"))
    os_name = (data.get("Metadata") or {}).get("OS") or {}
    lines = [
        f"## {image}",
        f"ОС: {os_name.get('Family', '?')} {os_name.get('Name', '')}".rstrip(),
        f"Знахідок HIGH/CRITICAL (записів пакет×CVE): {len(vulns)}",
        f"Унікальних CVE: {len(uniq)} — CRITICAL: {crit}, HIGH: {high}; "
        f"з виправленою версією пакета: {fixable}",
        "",
        "| CVE | Рівень | CVSS | Пакет | Встановлено | Виправлено в |",
        "|---|---|---|---|---|---|",
    ]
    top = sorted(uniq.values(), key=lambda v: (SEV_ORDER[v["Severity"]], -score(v), v["VulnerabilityID"]))
    for v in top[:10]:
        lines.append(
            f"| {v['VulnerabilityID']} | {v['Severity']} | {score(v) or '–'} | {v.get('PkgName', '')} "
            f"| {v.get('InstalledVersion', '')} | {v.get('FixedVersion') or 'немає (статус: ' + str(v.get('Status', '?')) + ')'} |"
        )
    lines.append("")
    return image, lines


def main() -> int:
    d = Path(sys.argv[1] if len(sys.argv) > 1 else "reports/trivy")
    files = sorted(d.glob("*.json"))
    if not files:
        print(f"У {d} немає JSON-звітів Trivy", file=sys.stderr)
        return 1
    out = ["# Зведення Trivy (HIGH, CRITICAL)", ""]
    for f in files:
        out += summarize(f)[1]
    text = "\n".join(out)
    (d / "summary.md").write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
