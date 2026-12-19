#!/usr/bin/env bash
# Автоматизований аналіз захищеності (етап 2 РГР). Виклик: tools/run_scans.sh <before|after>
# Працює без доступу до мережі: правила Semgrep і база PHP-бюлетенів клонуються заздалегідь
# (tools/fetch_offline_dbs.sh) за зафіксованими комітами.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; STAGE="${1:-before}"; OUT="$ROOT/reports/$STAGE"
TOOLS="${TOOLS_DIR:-$HOME/tools}"; mkdir -p "$OUT"
export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
cd "$ROOT"
# 1. SAST: реєстрові правила semgrep-rules (php) + власні правила
semgrep scan --metrics=off --disable-version-check --config "$TOOLS/semgrep-rules/php" \
  --config tools/semgrep/rgr_rules.yml --json --output "$OUT/semgrep.json" app >/dev/null 2>"$OUT/semgrep.log" || true
# 2. Сканування секретів (робоча копія та історія git)
"$TOOLS/gitleaks" dir app --report-format json --report-path "$OUT/gitleaks.json" --exit-code 0 >"$OUT/gitleaks.log" 2>&1
"$TOOLS/gitleaks" git . --report-format json --report-path "$OUT/gitleaks_history.json" --exit-code 0 >"$OUT/gitleaks_history.log" 2>&1
# 3. SCA: SBOM (CycloneDX) і зіставлення з базою PHP-бюлетенів
SYFT_CHECK_FOR_APP_UPDATE=false "$TOOLS/syft" scan dir:app -o cyclonedx-json="$OUT/sbom.cdx.json" -q 2>/dev/null || true
python3 -I tools/sca_check.py app "$TOOLS/security-advisories" > "$OUT/sca.json"
python3 -I tools/triage.py "$OUT/semgrep.json" "$STAGE" > "$OUT/triage.csv"
# 4. Сканування образів стенда (Trivy), якщо встановлено й образи зібрано
if command -v trivy >/dev/null 2>&1; then
  TOUT="$ROOT/reports/trivy"; mkdir -p "$TOUT"
  for img in rgr-dvwa:local mariadb:11.4 nginx:1.27-alpine; do
    name="$(echo "$img" | tr '/:' '__')"
    trivy image --scanners vuln --severity HIGH,CRITICAL --no-progress --format json \
      --output "$TOUT/$name.json" "$img" 2>/dev/null || true
  done
  python3 -I tools/trivy_summary.py "$TOUT" >/dev/null && echo "Trivy: JSON-звіти та summary.md у reports/trivy/"
else
  echo "Trivy не встановлено: запустіть bash tools/run_trivy.sh (Trivy в образі aquasec/trivy:0.77.0)"
fi
python3 -I tools/summarize.py "$OUT" | tee "$OUT/summary.txt"
