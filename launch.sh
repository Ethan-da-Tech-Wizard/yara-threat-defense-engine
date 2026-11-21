#!/usr/bin/env bash
# ==============================================================================
# launch.sh - Launcher & Test Runner for YARA Threat Defense Engine
# ==============================================================================
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="${DIR}/scripts:${PYTHONPATH:-}"

echo "=================================================================="
echo " 🛡️  YARA Threat Defense Engine (Dual-Engine YARA + ClamAV)"
echo "=================================================================="

if [ "${1:-}" = "test" ] || [ "${1:-}" = "--test" ]; then
    echo "[*] Running Test Suites..."
    python3 "${DIR}/scripts/test_twu_yara_vet.py"
    python3 "${DIR}/scripts/test_twu_scan_event.py"
    python3 "${DIR}/scripts/test_twu_scan.py"
    echo "=================================================================="
    echo "✅ All YARA Threat Defense Engine test suites passed cleanly!"
    echo "=================================================================="
    exit 0
fi

if [ "$#" -gt 0 ]; then
    exec python3 "${DIR}/scripts/twu_scan.py" "$@"
else
    echo "Usage: ./launch.sh [scan PATH... | test | --help]"
    echo ""
    echo "Example demo scan of repository scripts directory:"
    echo "------------------------------------------------------------------"
    exec python3 "${DIR}/scripts/twu_scan.py" "${DIR}/scripts" --json
fi
