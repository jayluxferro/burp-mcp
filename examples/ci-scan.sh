#!/bin/bash
# Example: Run a Burp scan from CI/CD or command line
# Usage: ./ci-scan.sh https://example.com
# Requires: .env with BURP_REST_API_BASE and BURP_REST_API_KEY

set -e
TARGET_URL="${1:-https://example.com}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_DIR"

echo "Starting Burp scan for $TARGET_URL..."
RESULT=$(uv run python -c "
import asyncio
from main import scan_urls_for_vulnerabilities, wait_for_scan_completion, get_scan_summary
result = asyncio.run(scan_urls_for_vulnerabilities(['$TARGET_URL']))
print(result)
" 2>/dev/null)

echo "$RESULT"
TASK_ID=$(echo "$RESULT" | sed -n "s/.*task_id: \([^ ]*\).*/\1/p")
if [ -n "$TASK_ID" ]; then
  echo ""
  echo "Waiting for scan to complete (polling every 15s, max 30 min)..."
  uv run python -c "
import asyncio
from main import wait_for_scan_completion, get_scan_summary
asyncio.run(wait_for_scan_completion('$TASK_ID', poll_interval_seconds=15, max_wait_seconds=1800))
summary = asyncio.run(get_scan_summary('$TASK_ID'))
print(summary)
"
fi
