"""Зведення результатів сканування для звіту."""
import collections, json, os, sys
out = sys.argv[1]
sg = json.load(open(os.path.join(out, "semgrep.json")))
res = sg["results"]
print(f"Semgrep: {len(res)} знахідок, помилок розбору: {len(sg.get('errors', []))}")
by_rule = collections.Counter(r["check_id"].split(".")[-1] for r in res)
for rule, n in by_rule.most_common():
    print(f"  {n:4d}  {rule}")
SCOPE = ("sqli/source/low.php", "sqli_blind/source/low.php", "exec/source/low.php",
         "xss_r/source/low.php", "xss_s/source/low.php", "xss_d/index.php", "dvwaPage.inc.php")
sc = [r for r in res if r["path"].endswith(SCOPE)]
print(f"У межах аудиту (scope): {len(sc)}")
for r in sc:
    print(f"  {r['path']}:{r['start']['line']}  {r['check_id'].split('.')[-1]}")
gl = json.load(open(os.path.join(out, "gitleaks.json")))
print(f"gitleaks: {len(gl)} знахідок")
for g in gl:
    print(f"  {g['File']}:{g['StartLine']}  {g['RuleID']}")
gh = os.path.join(out, "gitleaks_history.json")
if os.path.exists(gh):
    print(f"gitleaks (історія git): {len(json.load(open(gh)))} знахідок")
import csv
tr = list(csv.DictReader(open(os.path.join(out, "triage.csv"))))
print("Тріаж:", dict(collections.Counter(r["verdict"] for r in tr)))
sca = json.load(open(os.path.join(out, "sca.json")))
print(f"SCA: {len(sca['findings'])} записів")
for f in sca["findings"]:
    print(f"  {f['id']}  {f['severity']:6s} {f['component']}: {f['issue']}")
if os.path.exists(os.path.join(out, "sbom.cdx.json")):
    sb = json.load(open(os.path.join(out, "sbom.cdx.json")))
    print(f"SBOM CycloneDX {sb.get('specVersion')}: компонентів {len(sb.get('components', []))}")
