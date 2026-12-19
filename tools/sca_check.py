"""Аналіз складу ПЗ (SCA) для РГР без доступу до мережі.

1) Знаходить маніфести залежностей (composer.json) і перевіряє наявність файла
   фіксації версій (composer.lock).
2) Зіставляє оголошені пакети з офлайн-базою FriendsOfPHP/security-advisories:
   бюлетень вважається застосовним, якщо його діапазон уражених версій перетинається
   з діапазоном, дозволеним обмеженням composer.json.
3) Перевіряє посилання на базові образи в Dockerfile (рухомі мітки latest/мажорні).
4) Інвентаризує вбудовані сторонні бібліотеки (каталог external/).
Виклик: python3 sca_check.py <каталог_застосунку> <каталог_бази_бюлетенів>
"""
import json, os, re, sys
import yaml

def ver(s):
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3]) + (0,) * (3 - len(re.findall(r"\d+", s)[:3]))

def caret(c):                       # ^4.10 → [4.10.0, 5.0.0)
    lo = ver(c.lstrip("^~ ")); return lo, (lo[0] + 1, 0, 0)

def adv_range(vs):                  # ['>=4.0.0','<4.1.2'] → (lo, hi)
    lo, hi = (0, 0, 0), (999, 0, 0)
    for v in vs:
        if v.startswith(">="): lo = ver(v)
        elif v.startswith(">"): lo = ver(v)
        elif v.startswith("<"): hi = ver(v)
    return lo, hi

def main(app, db):
    out = {"manifests": [], "findings": []}
    for root, _, files in os.walk(app):
        if "composer.json" in files:
            p = os.path.join(root, "composer.json"); rel = os.path.relpath(p, app)
            req = json.load(open(p)).get("require", {})
            lock = os.path.exists(os.path.join(root, "composer.lock"))
            out["manifests"].append({"file": rel, "require": req, "lockfile": lock})
            if lock:
                for pk in json.load(open(os.path.join(root, "composer.lock"))).get("packages", []):
                    v = ver(pk["version"]); d = os.path.join(db, pk["name"]); hits = []
                    if os.path.isdir(d):
                        for f in sorted(os.listdir(d)):
                            a = yaml.safe_load(open(os.path.join(d, f)))
                            for b in (a.get("branches") or {}).values():
                                alo, ahi = adv_range(b.get("versions", []))
                                if alo <= v < ahi:
                                    hits.append({"advisory": f, "title": a.get("title"), "cve": a.get("cve")})
                    out["findings"].append({"id": "SCA-LOCK", "component": f'{pk["name"]} {pk["version"]} ({rel})',
                        "severity": "HIGH" if hits else "NONE", "advisories": hits,
                        "issue": f"бюлетенів для зафіксованої версії: {len(hits)}"})
            if not lock:
                out["findings"].append({"id": "SCA-01", "component": rel, "severity": "MEDIUM",
                    "cwe": "CWE-1357", "issue": "немає composer.lock: версії транзитивних залежностей визначаються в момент складання"})
            for pkg, c in req.items():
                if "/" not in pkg or lock: continue
                d = os.path.join(db, pkg); hits = []
                if os.path.isdir(d):
                    lo, hi = caret(c)
                    for f in sorted(os.listdir(d)):
                        a = yaml.safe_load(open(os.path.join(d, f)))
                        for b in (a.get("branches") or {}).values():
                            alo, ahi = adv_range(b.get("versions", []))
                            if alo < hi and lo < ahi:
                                hits.append({"advisory": f, "title": a.get("title"), "cve": a.get("cve")})
                out["findings"].append({"id": "SCA-PKG", "component": f"{pkg} {c}", "severity": "HIGH" if hits else "NONE",
                    "advisories": hits, "issue": f"бюлетенів у базі: {len(hits)}"})
    for root, _, files in os.walk(app):
        if "Dockerfile" in files:
            for line in open(os.path.join(root, "Dockerfile")):
                m = re.search(r"(?:FROM|--from=)\s*(\S+)", line)
                if m and ("@sha256" not in m.group(1)):
                    tag = m.group(1).split(":")[-1]
                    if tag in ("latest",) or re.fullmatch(r"\d+(-\w+)?", tag):
                        out["findings"].append({"id": "SCA-02", "component": m.group(1), "severity": "LOW",
                            "cwe": "CWE-1104", "issue": "образ за рухомою міткою без дайджесту — склад змінюється без зміни коду"})
    wf = os.path.join(app, ".github", "workflows")
    if os.path.isdir(wf):
        for f in sorted(os.listdir(wf)):
            for line in open(os.path.join(wf, f)):
                m = re.search(r"uses:\s*([\w./-]+)@(\S+)", line)
                if m and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                    out["findings"].append({"id": "SCA-04", "component": f"{m.group(1)}@{m.group(2)} ({f})",
                        "severity": "LOW", "cwe": "CWE-829",
                        "issue": "дія CI за рухомою міткою, а не за повним хешем коміту"})
    ext = os.path.join(app, "external")
    if os.path.isdir(ext):
        for name in sorted(os.listdir(ext)):
            out["findings"].append({"id": "SCA-03", "component": f"external/{name}", "severity": "INFO",
                "issue": "вбудована стороння бібліотека без маніфесту й версії — не видима для SCA-інструментів"})
    print(json.dumps(out, ensure_ascii=False, indent=1))

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
