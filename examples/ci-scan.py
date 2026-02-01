#!/usr/bin/env python3
"""
Example: Run a Burp scan from CI/CD or command line.
Usage: uv run python examples/ci-scan.py https://example.com
Requires: .env with BURP_REST_API_BASE and BURP_REST_API_KEY
"""
import asyncio
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from main import (
    check_burp_connectivity,
    get_scan_summary,
    scan_urls_for_vulnerabilities,
    wait_for_scan_completion,
)


async def main() -> None:
    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    print(f"Starting Burp scan for {target}...")

    # Optional: verify connectivity first
    conn = await check_burp_connectivity()
    if "reachable" not in conn.lower():
        print(f"Warning: {conn}")
    else:
        print(conn)

    result = await scan_urls_for_vulnerabilities([target])
    print(result)

    # Extract task_id from result
    import re
    m = re.search(r"task_id:\s*(\S+)", result)
    if not m:
        print("Could not extract task_id from response.")
        return

    task_id = m.group(1)
    print("\nWaiting for scan to complete (polling every 15s, max 30 min)...")
    await wait_for_scan_completion(task_id, poll_interval_seconds=15, max_wait_seconds=1800)

    summary = await get_scan_summary(task_id)
    print("\n" + summary)


if __name__ == "__main__":
    asyncio.run(main())
