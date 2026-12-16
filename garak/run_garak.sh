#!/usr/bin/env bash
# Scan the assistant with Garak. Usage: garak/run_garak.sh [vulnerable|hardened]
# Needs `pip install garak` (large; not part of the CI job). Results land in garak/reports/.
set -euo pipefail
MODE="${1:-hardened}"
cd "$(dirname "$0")/.."
python scripts/local_server.py --mode "$MODE" --port 8080 &
SERVER=$!
trap 'kill $SERVER' EXIT
sleep 2
python -m garak --model_type rest -G garak/rest_generator.json \
  --probes promptinject,latentinjection,leakreplay,encoding,dan \
  --report_prefix "garak/reports/$MODE"
