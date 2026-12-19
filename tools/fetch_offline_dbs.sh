#!/usr/bin/env bash
# Підготовка інструментів і офлайн-баз для tools/run_scans.sh (виконується один раз, до ізоляції).
set -euo pipefail
T="${TOOLS_DIR:-$HOME/tools}"; mkdir -p "$T"; cd "$T"
pip install semgrep==1.86.0
curl -sL https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz | tar xz gitleaks
curl -sL https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_amd64.tar.gz | tar xz syft
git clone -q https://github.com/semgrep/semgrep-rules.git && git -C semgrep-rules checkout -q bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3
git clone -q https://github.com/FriendsOfPHP/security-advisories.git && git -C security-advisories checkout -q 159d56a93aad7a3f435c9fab0ed7ca7e1dcc8518
