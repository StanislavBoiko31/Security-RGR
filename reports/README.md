# Результати аудиту

- `before/` — сканування на стані ДО виправлень (semgrep.json, gitleaks.json,
  gitleaks_history.json, sbom.cdx.json, sca.json, triage.csv, summary.txt).
- `after/` — повторне сканування на стані ПІСЛЯ виправлень.
- `trivy/` — повні JSON-звіти Trivy по образах стенда (`rgr-dvwa_local.json`,
  `mariadb_11.4.json`, `nginx_1.27-alpine.json`) і зведення `summary.md`
  (`bash tools/run_trivy.sh`).
- `pytest/before.txt`, `pytest/after.txt` — вивід регресійних тестів (7 failed→8 passed).

Зведення й тріаж формуються автоматично: `tools/run_scans.sh`, `tools/triage.py`.
