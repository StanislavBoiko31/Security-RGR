#!/usr/bin/env bash
# Сканування образів стенда Trivy (HIGH, CRITICAL) з повними JSON-звітами в reports/trivy/.
# Trivy запускається з офіційного образу фіксованої версії, тож окремо встановлювати його не треба.
# Перед запуском зберіть стенд: docker compose build && docker compose pull
# Виклик (Linux / macOS / WSL / Git Bash): bash tools/run_trivy.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/reports/trivy"; mkdir -p "$OUT"
TRIVY_IMAGE="aquasec/trivy:0.77.0"
IMAGES=("rgr-dvwa:local" "mariadb:11.4" "nginx:1.27-alpine")

# Під Git Bash на Windows вимикаємо перетворення шляхів MSYS для docker.sock.
export MSYS_NO_PATHCONV=1

for img in "${IMAGES[@]}"; do
  name="$(echo "$img" | tr '/:' '__')"
  echo ">> Trivy: $img"
  docker run --rm \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v trivy-cache:/root/.cache/ \
    -v "$OUT":/out \
    "$TRIVY_IMAGE" image --scanners vuln --severity HIGH,CRITICAL --no-progress \
    --format json --output "/out/$name.json" "$img"
done

python3 -I "$ROOT/tools/trivy_summary.py" "$OUT" || python -I "$ROOT/tools/trivy_summary.py" "$OUT"
echo "Готово: reports/trivy/*.json і reports/trivy/summary.md"
