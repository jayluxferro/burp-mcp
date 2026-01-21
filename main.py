#!/usr/bin/env python3

import httpx
from mcp.server.fastmcp import FastMCP
from dotenv import load_dotenv
import os

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

# Initialize FastMCP server
mcp = FastMCP("Burp-REST-API")

# Constants
BURP_REST_API_BASE = os.getenv("BURP_REST_API_BASE")
BURP_REST_API_KEY = os.getenv("BURP_REST_API_KEY")
BURP_REST_API_VERSION = os.getenv("BURP_REST_API_VERSION")
DEFAULT_HEADERS = {
    "User-Agent": "BURP AGENT",
    "Accept": "applicaton/json",
    "Content-Type": "application/json",
}


async def make_api_request(
    method: str, request_path: str, payload: dict | None = None
) -> httpx.Response | None:
    """
    Make a request to the BURP API.
    """
    async with httpx.AsyncClient() as client:
        try:
            response = await client.request(
                method,
                f"{BURP_REST_API_BASE}/{BURP_REST_API_KEY}/{BURP_REST_API_VERSION}/{request_path}",
                json=payload,
                headers=DEFAULT_HEADERS,
                timeout=30,
            )
            response.raise_for_status()
            return response
        except Exception:
            return None


@mcp.tool("burp_suite_security_issue_definitions")
async def get_knowledge_base_issue_definitions() -> str:
    """
    Get all Burp Suite security issues definitions
    """
    security_definitions = []
    _security_definitions = await make_api_request(
        "GET", "/knowledge_base/issue_definitions"
    )

    if _security_definitions is not None:
        for _ in _security_definitions.json():
            security_definition = f"""
Issue Name: {_['name']}
Description: {_['description']}
Remediation: {_.get('remediation', 'None')}
References: {_.get('references', 'None')}
Vulnerability Classifications: {_.get('vulnerability_classifications', 'None')}
"""
            security_definitions.append(security_definition)
    return "\n---\n".join(security_definitions)


@mcp.tool("scan_urls_for_vulnerabilities")
async def scan_urls_for_vulnerabilities(urls: list) -> str | None:
    """
    Scan url(s) for security vulnerabilities

    Args:
        url: list of urls

    Returns:
        task_id: used to retrieve results of the scan initiated
    """

    scan_request = await make_api_request("POST", "/scan", {"urls": urls})
    if scan_request is not None and scan_request.status_code == 201:
        return f"Scan for {','.join(urls)} has been initiated with task_id {scan_request.headers.get('location', '')}."
    return "Failed to initiate scan."


@mcp.tool("check_security_scan_progress")
async def check_security_scan_progress(
    task_id: str | int, severity: str = "high"
) -> str | None:
    """
    Retrieves scan progress and details using the task_id

    Args:
        task_id: Task ID from an initiated scan
        severity: low, info, medium, high (default is high)
    """

    scan_analysis = await make_api_request("GET", f"/scan/{task_id}")
    if scan_analysis is not None and scan_analysis.status_code == 200:
        scan_details = scan_analysis.json()
        scan_status = "In Progress"
        if (
            scan_details["scan_status"] == "succeeded"
            or scan_details["scan_status"] == "failed"
        ):
            scan_status = "Completed"

        security_issues = ""
        for event in scan_details["issue_events"]:
            issue = event["issue"]
            if issue["severity"] == severity:
                security_issues += f'\n*Issue Name*: {issue["name"]}\n*Issue Path*: {issue["origin"]}{issue["path"]}\n*Severity*: {issue["severity"]}\n*Confidence*: {issue["confidence"]}\n*Description*: ```{issue.get("description", "None")}```\n*Issue Background*: ```{issue.get("issue_background", "None")}```\n'

        return (
            f"*Task ID*: {task_id}\n*Scan Progress*: {scan_status}\n{security_issues}"
        )
    return "Cannot fetch scan details."


async def main():
    res = await scan_urls_for_vulnerabilities(["https://www.ejara.io"])
    print(res)


if __name__ == "__main__":
    # Initialize and run the server
    mcp.run(transport="stdio")
