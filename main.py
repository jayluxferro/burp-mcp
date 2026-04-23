#!/usr/bin/env python3
"""
Burp Suite MCP Server — Exposes Burp REST API as MCP tools for AI assistants.
"""

import argparse
import asyncio
import logging
import os
import sys
from typing import Any

import httpx
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

# Initialize FastMCP server
mcp = FastMCP("Burp-REST-API")
logger = logging.getLogger(__name__)

# Constants
BURP_REST_API_BASE: str | None = os.getenv("BURP_REST_API_BASE")
BURP_REST_API_KEY: str | None = os.getenv("BURP_REST_API_KEY")
BURP_REST_API_VERSION: str = os.getenv("BURP_REST_API_VERSION", "v0.1")
DEFAULT_HEADERS: dict[str, str] = {
    "User-Agent": "BURP AGENT",
    "Accept": "application/json",
    "Content-Type": "application/json",
}


def _validate_config() -> str | None:
    """Validate env vars. Returns error message if invalid, None if ok."""
    if not BURP_REST_API_BASE:
        return (
            "Burp API not configured. Set BURP_REST_API_BASE in .env. "
            "See .env.example for reference."
        )
    return None


async def make_api_request(
    method: str, request_path: str, payload: dict[str, Any] | None = None
) -> httpx.Response | None:
    """
    Make a request to the Burp REST API.
    Returns None on failure; logs the error for debugging.
    """
    err = _validate_config()
    if err:
        logger.warning(err)
        return None

    path = request_path.lstrip("/")
    if BURP_REST_API_KEY:
        url = f"{BURP_REST_API_BASE}/{BURP_REST_API_KEY}/{BURP_REST_API_VERSION}/{path}"
    else:
        url = f"{BURP_REST_API_BASE}/{BURP_REST_API_VERSION}/{path}"
    async with httpx.AsyncClient() as client:
        try:
            response = await client.request(
                method,
                url,
                json=payload,
                headers=DEFAULT_HEADERS,
                timeout=30,
            )
            response.raise_for_status()
            return response
        except httpx.HTTPStatusError as e:
            logger.warning(
                "Burp API HTTP error: %s %s",
                e.response.status_code,
                e.response.text[:200],
            )
            return None
        except httpx.RequestError as e:
            logger.warning("Burp API request failed: %s", e)
            return None
        except Exception as e:
            logger.warning("Burp API unexpected error: %s", e)
            return None


def _parse_task_id(location: str | None) -> str | None:
    """Extract task_id from Location header (e.g. /v0.1/scan/123 -> 123)."""
    if not location:
        return None
    parts = location.rstrip("/").split("/")
    return parts[-1] if parts else None


def _normalize_task_id(task_id: str | int) -> str:
    """Normalize task_id to numeric string (handles full path or ID)."""
    tid = str(task_id)
    if "/" in tid:
        parsed = _parse_task_id(tid)
        return parsed or tid
    return tid


# --- MCP Tools ---


@mcp.tool("burp_suite_security_issue_definitions")
async def get_knowledge_base_issue_definitions() -> str:
    """
    Get all Burp Suite security issue definitions (name, description, remediation, references).
    """
    security_definitions: list[str] = []
    resp = await make_api_request("GET", "/knowledge_base/issue_definitions")

    if resp is not None:
        data = resp.json()
        if isinstance(data, list):
            for item in data:
                security_definition = f"""
Issue Name: {item.get('name', 'Unknown')}
Description: {item.get('description', 'N/A')}
Remediation: {item.get('remediation', 'None')}
References: {item.get('references', 'None')}
Vulnerability Classifications: {item.get('vulnerability_classifications', 'None')}
"""
                security_definitions.append(security_definition)
    return (
        "\n---\n".join(security_definitions)
        if security_definitions
        else "No security definitions available."
    )


@mcp.tool("scan_urls_for_vulnerabilities")
async def scan_urls_for_vulnerabilities(
    urls: list[str],
    scope: str | None = None,
) -> str:
    """
    Scan URL(s) for security vulnerabilities.

    Args:
        urls: List of URLs to scan
        scope: Optional scope configuration (passed to API if supported)
    """
    payload: dict[str, Any] = {"urls": urls}
    if scope:
        payload["scope"] = scope

    scan_request = await make_api_request("POST", "/scan", payload)
    if scan_request is not None and scan_request.status_code == 201:
        location = scan_request.headers.get("location")
        task_id = _parse_task_id(location) or location or "unknown"
        return f"Scan for {', '.join(urls)} has been initiated. task_id: {task_id}"
    return "Failed to initiate scan."


@mcp.tool("check_security_scan_progress")
async def check_security_scan_progress(
    task_id: str | int, severity: str = "all"
) -> str:
    """
    Retrieves scan progress and details using the task_id.

    Args:
        task_id: Task ID from an initiated scan (numeric ID or full path)
        severity: Filter issues: low, info, medium, high, or "all" (default)
    """
    tid = _normalize_task_id(task_id)
    resp = await make_api_request("GET", f"/scan/{tid}")
    if resp is None or resp.status_code != 200:
        return "Cannot fetch scan details."

    scan_details: dict[str, Any] = resp.json()
    scan_status = "In Progress"
    if scan_details.get("scan_status") in ("succeeded", "failed"):
        scan_status = "Completed"

    issue_events = scan_details.get("issue_events", [])
    security_issues = ""
    for event in issue_events:
        issue = event.get("issue", {})
        issue_severity = issue.get("severity", "")
        if severity != "all" and issue_severity != severity:
            continue
        security_issues += (
            f'\n*Issue Name*: {issue.get("name", "Unknown")}\n'
            f'*Issue Path*: {issue.get("origin", "")}{issue.get("path", "")}\n'
            f'*Severity*: {issue_severity}\n'
            f'*Confidence*: {issue.get("confidence", "N/A")}\n'
            f'*Description*: ```{issue.get("description", "None")}```\n'
            f'*Issue Background*: ```{issue.get("issue_background", "None")}```\n'
        )

    if not security_issues:
        security_issues = (
            "\n(No issues matching filter)" if severity != "all" else "\n(No issues found)"
        )

    return f"*Task ID*: {tid}\n*Scan Progress*: {scan_status}\n{security_issues}"


@mcp.tool("get_scan_summary")
async def get_scan_summary(task_id: str | int) -> str:
    """
    Get a high-level summary of scan results: total issues by severity.

    Args:
        task_id: Task ID from an initiated scan
    """
    tid = _normalize_task_id(task_id)
    resp = await make_api_request("GET", f"/scan/{tid}")
    if resp is None or resp.status_code != 200:
        return "Cannot fetch scan details."

    scan_details: dict[str, Any] = resp.json()
    scan_status = scan_details.get("scan_status", "unknown")
    issue_events = scan_details.get("issue_events", [])

    counts: dict[str, int] = {}
    for event in issue_events:
        issue = event.get("issue", {})
        sev = issue.get("severity", "unknown")
        counts[sev] = counts.get(sev, 0) + 1

    lines = [f"*Task ID*: {tid}", f"*Scan Status*: {scan_status}", "*Issues by severity*:"]
    for sev in ("high", "medium", "low", "info"):
        if sev in counts:
            lines.append(f"  - {sev}: {counts[sev]}")
    for sev, n in sorted(counts.items()):
        if sev not in ("high", "medium", "low", "info"):
            lines.append(f"  - {sev}: {n}")
    lines.append(f"*Total*: {sum(counts.values())}")

    return "\n".join(lines)


@mcp.tool("list_active_scans")
async def list_active_scans() -> str:
    """
    List running and pending scans. May not be supported by all Burp API versions.
    """
    resp = await make_api_request("GET", "/scan")
    if resp is None:
        return (
            "Could not list scans. The Burp REST API may not support GET /scan. "
            "Check that Burp is running and the API is enabled."
        )
    if resp.status_code == 404 or resp.status_code == 405:
        return "The Burp REST API does not support listing scans (GET /scan). Use check_security_scan_progress with a known task_id."

    data = resp.json()
    if isinstance(data, list) and data:
        lines = ["*Active scans*:"]
        for item in data:
            tid = item.get("task_id") or item.get("id") or item.get("scan_id", "?")
            status = item.get("scan_status") or item.get("status", "?")
            urls = item.get("urls", [])
            lines.append(f"  - task_id: {tid}, status: {status}, urls: {urls}")
        return "\n".join(lines)
    return "No active scans."


@mcp.tool("cancel_scan")
async def cancel_scan(task_id: str | int) -> str:
    """
    Cancel a scan by task_id. May not be supported by all Burp API versions.

    Args:
        task_id: Task ID of the scan to cancel
    """
    tid = _normalize_task_id(task_id)
    resp = await make_api_request("DELETE", f"/scan/{tid}")
    if resp is not None and resp.status_code in (200, 204):
        return f"Scan {tid} has been cancelled."
    return (
        f"Could not cancel scan {tid}. The Burp REST API may not support DELETE /scan/{{id}}."
    )


@mcp.tool("check_burp_connectivity")
async def check_burp_connectivity() -> str:
    """
    Test connectivity to the Burp REST API. Validates config and performs a simple request.
    """
    err = _validate_config()
    if err:
        return f"Configuration error: {err}"

    resp = await make_api_request("GET", "/knowledge_base/issue_definitions")
    if resp is not None:
        return (
            f"Burp API is reachable at {BURP_REST_API_BASE}. "
            "Configuration is valid and the API responded successfully."
        )
    return (
        f"Cannot reach Burp API at {BURP_REST_API_BASE}. "
        "Check that Burp is running, the REST API is enabled, and the API key is correct."
    )


@mcp.tool("wait_for_scan_completion")
async def wait_for_scan_completion(
    task_id: str | int,
    poll_interval_seconds: int = 10,
    max_wait_seconds: int = 3600,
) -> str:
    """
    Poll scan progress until the scan completes or times out.
    Useful for long-running scans in CI/CD.

    Args:
        task_id: Task ID from an initiated scan
        poll_interval_seconds: Seconds between polls (default: 10)
        max_wait_seconds: Maximum time to wait (default: 3600 = 1 hour)
    """
    tid = _normalize_task_id(task_id)
    elapsed = 0

    while elapsed < max_wait_seconds:
        resp = await make_api_request("GET", f"/scan/{tid}")
        if resp is None:
            return f"Cannot fetch scan {tid}. Connection may have failed."

        data: dict[str, Any] = resp.json()
        status = data.get("scan_status", "")
        if status in ("succeeded", "failed"):
            return (
                f"Scan {tid} completed with status: {status}. "
                f"Use check_security_scan_progress or get_scan_summary for details."
            )

        await asyncio.sleep(poll_interval_seconds)
        elapsed += poll_interval_seconds

    return (
        f"Scan {tid} did not complete within {max_wait_seconds}s. "
        f"Use check_security_scan_progress to check current status."
    )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Burp Suite MCP Server",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "http"],
        default="stdio",
        help="Transport to use: stdio (default), sse (Server-Sent Events), or http (streamable HTTP)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind to when using sse or http transport",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to listen on when using sse or http transport",
    )
    return parser.parse_args()


def _run_mcp_server() -> None:
    """Run the MCP server. Validates config and exits with clear message if invalid."""
    err = _validate_config()
    if err:
        print(err, file=sys.stderr)
        sys.exit(1)

    args = _parse_args()
    transport = "streamable-http" if args.transport == "http" else args.transport

    kwargs: dict = {}
    if transport in ("sse", "streamable-http"):
        kwargs["host"] = args.host
        kwargs["port"] = args.port

    mcp.run(transport=transport, **kwargs)


if __name__ == "__main__":
    _run_mcp_server()
