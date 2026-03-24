"""
Veracode MCP Server

Exposes Veracode Static Analysis (Policy Scan / Upload API) as MCP tools
that Cursor can invoke to:
  1. Zip compiled build output
  2. Upload to Veracode and start a scan
  3. Poll until the scan completes
  4. Retrieve structured findings
  5. Save the raw XML report

Run standalone for testing:
  python server.py

Cursor wires it via .cursor/mcp.json (stdio transport).

Credentials are read from a .env file in the same directory as this script,
or from environment variables VERACODE_API_ID / VERACODE_API_KEY.
"""

import os
import time
import zipfile
from pathlib import Path

from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

from veracode_client import VeracodeClient

# Load .env that lives next to this script
load_dotenv(Path(__file__).parent / ".env")

mcp = FastMCP(
    name="veracode",
    instructions=(
        "Use these tools to upload compiled binaries to Veracode, poll for scan "
        "completion, retrieve Static Analysis and SCA findings, and download reports.\n\n"
        "Static Analysis (SAST) flow:\n"
        "  1. zip_build_output        — pack the bin/ folder\n"
        "  2. upload_and_scan         — send ZIP to Veracode\n"
        "  3. get_scan_status         — poll until status is 'Results Ready'\n"
        "  4. get_policy_status       — check overall policy compliance\n"
        "  5. get_findings            — read SAST findings and fix them\n"
        "  6. get_sca_findings        — retrieve SCA CVEs from the policy scan\n"
        "  7. get_sca_licenses        — check license compliance for dependencies\n"
        "  8. generate_security_report — create a full markdown security report\n"
        "  9. (fix code, rebuild, repeat from step 1)\n\n"
        "SCA via the Agent SCA REST API (repository/SourceClear scans):\n"
        "  1. list_sca_workspaces     — find your SCA workspace ID\n"
        "  2. list_sca_projects       — list projects in a workspace\n"
        "  3. get_sca_vulnerabilities — retrieve CVEs for a workspace or project\n"
        "  4. get_agent_sca_findings  — search by CVE across all agent-scanned repos\n\n"
        "Note: get_sca_findings / get_sca_vulnerabilities cover Upload API policy\n"
        "scans; get_agent_sca_findings covers Type:Repository / agent scans."
    ),
)


# ── credential helper ─────────────────────────────────────────────────────────

def _client() -> VeracodeClient:
    api_id  = os.getenv("VERACODE_API_ID",  "")
    api_key = os.getenv("VERACODE_API_KEY", "")
    if not api_id or not api_key:
        raise RuntimeError(
            "VERACODE_API_ID and VERACODE_API_KEY must be set "
            "in the .env file or as environment variables."
        )
    return VeracodeClient(api_id, api_key)


# ── tools ─────────────────────────────────────────────────────────────────────

@mcp.tool()
def zip_build_output(bin_folder_path: str, output_zip_path: str = "") -> str:
    """
    Create a Veracode-ready ZIP from a compiled build output folder.

    Includes all .dll, .exe, and .pdb files found recursively.
    If output_zip_path is omitted the ZIP is placed next to bin_folder_path
    as 'upload.zip'.

    Args:
        bin_folder_path: Absolute path to the folder containing compiled
                         binaries (e.g. D:/dev/Veracode/VulnerableWebApp/bin).
        output_zip_path: Optional absolute path for the resulting ZIP file.

    Returns:
        Absolute path to the created ZIP file.
    """
    bin_path = Path(bin_folder_path)
    if not bin_path.exists():
        raise FileNotFoundError(f"Folder not found: {bin_folder_path}")

    zip_path = Path(output_zip_path) if output_zip_path else bin_path.parent / "upload.zip"

    _INCLUDE_EXTS = {".dll", ".exe", ".pdb"}
    included: list[str] = []

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for file in bin_path.rglob("*"):
            if file.is_file() and file.suffix.lower() in _INCLUDE_EXTS:
                # Store files flat (Veracode does not need the directory tree)
                zf.write(file, file.name)
                included.append(file.name)

    if not included:
        raise RuntimeError(
            f"No .dll/.exe/.pdb files found under {bin_folder_path}. "
            "Build the project first."
        )

    return (
        f"ZIP created: {zip_path}\n"
        f"Files included ({len(included)}): {', '.join(included)}"
    )


@mcp.tool()
def list_applications() -> str:
    """
    List all applications in the Veracode account.

    Returns:
        A formatted table of app_id and app_name.
    """
    apps = _client().list_applications()
    if not apps:
        return "No applications found in this Veracode account."

    lines = [f"{'app_id':<12}  app_name", "-" * 50]
    for a in apps:
        lines.append(f"{a['app_id']:<12}  {a['app_name']}")
    return "\n".join(lines)


@mcp.tool()
def create_application(app_name: str, business_criticality: str = "High") -> str:
    """
    Create a new application in Veracode.

    Args:
        app_name:             Display name for the application.
        business_criticality: VeryHigh | High | Medium | Low | VeryLow
                              (default: High)

    Returns:
        The new app_id and app_name.
    """
    result = _client().create_application(app_name, business_criticality)
    return (
        f"Application created.\n"
        f"  app_id  : {result['app_id']}\n"
        f"  app_name: {result['app_name']}"
    )


@mcp.tool()
def upload_and_scan(zip_file_path: str, app_id: str) -> str:
    """
    Upload a ZIP file to Veracode and start a Static Analysis (policy) scan.

    The scan will run automatically after the pre-scan succeeds
    (auto_scan=true).  Poll get_scan_status until status is 'Results Ready'.

    Args:
        zip_file_path: Absolute path to the ZIP file produced by zip_build_output.
        app_id:        Veracode numeric application ID (from list_applications).

    Returns:
        The build_id that was created and the initial status.
    """
    client = _client()

    upload = client.upload_file(app_id, zip_file_path)
    build_id = upload.get("build_id", "")

    prescan = client.begin_prescan(app_id, auto_scan=True)
    build_id = prescan.get("build_id") or build_id

    return (
        f"Scan started.\n"
        f"  app_id  : {app_id}\n"
        f"  build_id: {build_id}\n"
        f"  file    : {upload.get('file_name', '')}\n\n"
        f"Poll with get_scan_status(app_id='{app_id}', build_id='{build_id}') "
        f"every ~60 s until status is 'Results Ready'."
    )


@mcp.tool()
def get_scan_status(app_id: str, build_id: str = "") -> str:
    """
    Check the current status of a Veracode scan.

    Veracode status progression:
      Pre-Scan Submitted → Pre-Scan Success → Scan In Process → Results Ready

    Args:
        app_id:   Veracode numeric application ID.
        build_id: Build ID returned by upload_and_scan (optional;
                  omit to query the most recent build).

    Returns:
        Human-readable status string.
    """
    info   = _client().get_build_info(app_id, build_id or None)
    status = info.get("status", "") or "Pre-Scan Submitted / Queued"
    ready  = info.get("status", "") == "Results Ready"

    lines = [
        f"app_id        : {info['app_id']}",
        f"build_id      : {info['build_id']}",
        f"version       : {info['version']}",
        f"status        : {status}",
        f"results_ready : {info.get('results_ready', 'false')}",
    ]
    if info.get("published_date"):
        lines.append(f"published     : {info['published_date']}")

    lines.append("")
    if ready:
        lines.append("Scan complete. Call get_findings to retrieve results.")
    else:
        lines.append("Scan still in progress. Poll again in ~60 seconds.")

    return "\n".join(lines)


@mcp.tool()
def get_findings(app_id: str, build_id: str = "") -> str:
    """
    Retrieve all findings from a completed Veracode scan.

    The tool checks scan status first; if the scan is not yet complete it
    returns the current status instead of partial data.

    Findings are sorted by severity (highest first) and include the source
    file path and line number so you can locate and fix the issues directly.

    Args:
        app_id:   Veracode numeric application ID.
        build_id: Build ID (optional; omit to use the most recent build).

    Returns:
        Formatted findings report with CWE, severity, file, line, description.
    """
    client = _client()

    status_info = client.get_build_info(app_id, build_id or None)
    status      = status_info.get("status", "")
    actual_bid  = build_id or status_info.get("build_id", "")

    if status != "Results Ready":
        display_status = status or "Pre-Scan Submitted / Queued"
        return (
            f"Scan not complete yet.\n"
            f"  build_id      : {actual_bid}\n"
            f"  status        : {display_status}\n"
            f"  results_ready : {status_info.get('results_ready', 'false')}\n\n"
            "Call get_scan_status to keep polling."
        )

    report_xml = client.get_detailed_report_xml(actual_bid)
    findings   = client.parse_findings(report_xml)
    return client.format_findings_report(findings, build_id=actual_bid)


@mcp.tool()
def download_report(build_id: str, output_path: str = "") -> str:
    """
    Download the raw Veracode detailed-report XML for a completed scan.

    Args:
        build_id:    Build ID of the completed scan.
        output_path: Absolute path where the XML should be saved.
                     Defaults to the current working directory as
                     'veracode_report_<build_id>.xml'.

    Returns:
        Path to the saved report file.
    """
    client     = _client()
    report_xml = client.get_detailed_report_xml(build_id)

    if not output_path:
        output_path = str(Path.cwd() / f"veracode_report_{build_id}.xml")

    Path(output_path).write_text(report_xml, encoding="utf-8")
    return f"Report saved: {output_path}  ({len(report_xml):,} bytes)"


# ── statuses that mean the scan engine is finished (pass or fail) ─────────────
_TERMINAL_STATUSES = {"Results Ready", "No Modules Defined", "Scan Error"}
_POLL_INTERVAL_S   = 60   # seconds between status checks
_DEFAULT_TIMEOUT_S = 7200 # 2 hours


@mcp.tool()
def scan_and_await_results(
    zip_file_path: str,
    app_id: str,
    poll_interval: int = _POLL_INTERVAL_S,
    timeout_seconds: int = _DEFAULT_TIMEOUT_S,
    save_report_path: str = "",
) -> str:
    """
    Upload a ZIP to Veracode, wait for the scan to complete, then return findings.

    This is an all-in-one blocking tool.  Call it once; it polls Veracode
    internally every `poll_interval` seconds and returns only when the scan
    reaches a terminal status (Results Ready, Scan Error, etc.) or when
    `timeout_seconds` elapses.  No manual polling needed.

    Typical usage after rebuilding the project:
      1. zip_build_output  — pack the bin/ folder
      2. scan_and_await_results  — this tool does everything else

    Args:
        zip_file_path:    Absolute path to the ZIP produced by zip_build_output.
        app_id:           Veracode numeric application ID (from list_applications).
        poll_interval:    Seconds between status checks (default 60).
        timeout_seconds:  Maximum total wait time in seconds (default 7200 = 2 h).
        save_report_path: Optional path to save the raw XML report. If omitted
                          the report is saved next to the ZIP as
                          veracode_report_<build_id>.xml.

    Returns:
        Formatted findings report ready for Cursor to parse and act on,
        or a timeout / error message if the scan does not complete in time.
    """
    client = _client()

    # ── 1. Upload and start scan ──────────────────────────────────────────────
    if not Path(zip_file_path).exists():
        raise FileNotFoundError(f"ZIP not found: {zip_file_path}")

    upload  = client.upload_file(app_id, zip_file_path)
    build_id = upload.get("build_id", "")

    prescan  = client.begin_prescan(app_id, auto_scan=True)
    build_id = prescan.get("build_id") or build_id

    log_lines = [
        f"Scan started — app_id={app_id}  build_id={build_id}",
        f"File uploaded: {upload.get('file_name', zip_file_path)}",
        f"Polling every {poll_interval}s (timeout {timeout_seconds}s) ...",
        "",
    ]

    # ── 2. Poll until terminal status ─────────────────────────────────────────
    deadline    = time.time() + timeout_seconds
    last_status = ""
    elapsed_s   = 0

    while time.time() < deadline:
        time.sleep(poll_interval)
        elapsed_s += poll_interval

        info   = client.get_build_info(app_id, build_id)
        status = info.get("status", "")

        if status != last_status:
            log_lines.append(f"  [{elapsed_s:>5}s]  status → {status or '(waiting)'}")
            last_status = status

        if status in _TERMINAL_STATUSES:
            break
    else:
        log_lines.append(
            f"\nTimed out after {timeout_seconds}s — last status: {last_status}.\n"
            "Use get_scan_status / get_findings to check manually."
        )
        return "\n".join(log_lines)

    log_lines.append("")

    # ── 3. Handle non-success terminal states ─────────────────────────────────
    if last_status != "Results Ready":
        log_lines.append(f"Scan ended with status '{last_status}' — no findings to retrieve.")
        return "\n".join(log_lines)

    # ── 4. Download and save raw report ───────────────────────────────────────
    report_xml = client.get_detailed_report_xml(build_id)

    report_path = save_report_path or str(
        Path(zip_file_path).parent / f"veracode_report_{build_id}.xml"
    )
    Path(report_path).write_text(report_xml, encoding="utf-8")
    log_lines.append(f"Report saved: {report_path}")
    log_lines.append("")

    # ── 5. Parse and return findings ──────────────────────────────────────────
    findings = client.parse_findings(report_xml)
    log_lines.append(client.format_findings_report(findings, build_id=build_id))

    return "\n".join(log_lines)


# ── SCA tools ─────────────────────────────────────────────────────────────────

@mcp.tool()
def get_sca_findings(app_id: str, build_id: str = "") -> str:
    """
    Retrieve Software Composition Analysis (SCA) findings from a completed
    Veracode policy scan.

    SCA findings list third-party open-source components that contain known
    CVEs (Common Vulnerabilities and Exposures).  They are embedded in the
    same detailed-report XML as static-analysis findings, so no separate scan
    is required — the policy scan must simply have SCA enabled in the
    application profile.

    The tool checks scan status first; if the scan is not yet complete it
    returns the current status instead of partial data.

    Args:
        app_id:   Veracode numeric application ID (from list_applications).
        build_id: Build ID returned by upload_and_scan (optional; omit to
                  use the most recent build).

    Returns:
        Formatted SCA report listing vulnerable components, CVEs, CVSS scores,
        licence information, and policy-violation flags.
    """
    client = _client()

    status_info = client.get_build_info(app_id, build_id or None)
    status      = status_info.get("status", "")
    actual_bid  = build_id or status_info.get("build_id", "")

    if status != "Results Ready":
        display_status = status or "Pre-Scan Submitted / Queued"
        return (
            f"Scan not complete yet.\n"
            f"  build_id      : {actual_bid}\n"
            f"  status        : {display_status}\n"
            f"  results_ready : {status_info.get('results_ready', 'false')}\n\n"
            "Call get_scan_status to keep polling."
        )

    report_xml = client.get_detailed_report_xml(actual_bid)
    components = client.parse_sca_findings(report_xml)
    return client.format_sca_findings_report(components, build_id=actual_bid)


@mcp.tool()
def list_sca_workspaces() -> str:
    """
    List all SCA workspaces in the Veracode account.

    SCA workspaces are containers for agent-based SCA projects (srcclr scans).
    Use the workspace ID returned here with list_sca_projects and
    get_sca_vulnerabilities.

    Returns:
        A formatted table of workspace IDs and names.
    """
    workspaces = _client().list_sca_workspaces()
    if not workspaces:
        return "No SCA workspaces found in this Veracode account."

    lines = [f"{'workspace_id':<38}  name", "-" * 70]
    for ws in workspaces:
        lines.append(f"{ws['id']:<38}  {ws['name']}")
    return "\n".join(lines)


@mcp.tool()
def list_sca_projects(workspace_id: str) -> str:
    """
    List all SCA projects in a workspace.

    Each project corresponds to a repository scanned by the Veracode SCA agent
    (srcclr CLI or CI/CD integration).

    Args:
        workspace_id: The workspace UUID returned by list_sca_workspaces.

    Returns:
        A formatted table with project IDs, names, last scan dates, and
        open issue counts.
    """
    projects = _client().list_sca_projects(workspace_id)
    if not projects:
        return f"No projects found in workspace {workspace_id}."

    lines = [
        f"{'project_id':<38}  {'last_scan':<12}  {'issues':>6}  name",
        "-" * 80,
    ]
    for p in projects:
        counts    = p.get("issue_counts") or {}
        total_iss = counts.get("vulnerability", 0) if isinstance(counts, dict) else 0
        scan_date = (p["last_scan_date"] or "")[:10]
        lines.append(f"{p['id']:<38}  {scan_date:<12}  {total_iss:>6}  {p['name']}")
    return "\n".join(lines)


@mcp.tool()
def get_sca_vulnerabilities(workspace_id: str, project_id: str = "") -> str:
    """
    Retrieve SCA vulnerability issues from a workspace or a specific project.

    This tool queries the Veracode SCA REST API (agent-based scan results).
    It is independent of policy scans — use it when your team runs srcclr
    agent scans in CI/CD pipelines.

    Args:
        workspace_id: The workspace UUID (from list_sca_workspaces).
        project_id:   Optional project UUID (from list_sca_projects).
                      Omit to retrieve vulnerabilities across the entire workspace.

    Returns:
        Formatted list of CVEs grouped by severity with library name, version,
        CVSS scores, and recommended fix versions.
    """
    issues = _client().get_sca_vulnerabilities(workspace_id, project_id)
    if not issues:
        scope = f"project {project_id}" if project_id else f"workspace {workspace_id}"
        return f"No SCA vulnerability issues found in {scope}."

    # Group by severity for readability
    _SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    issues.sort(key=lambda i: (
        _SEV_ORDER.get((i["severity"] or "").upper(), 9),
        i["library"],
    ))

    active   = [i for i in issues if not i["ignored"]]
    ignored  = [i for i in issues if i["ignored"]]

    scope_label = f"project {project_id}" if project_id else f"workspace {workspace_id}"
    lines = [
        "=" * 70,
        f"  VERACODE SCA VULNERABILITIES   {scope_label}",
        f"  Active issues: {len(active)}   Ignored: {len(ignored)}   Total: {len(issues)}",
        "=" * 70,
        "",
    ]

    for idx, iss in enumerate(active, start=1):
        cvss = iss["cvss3_score"] or iss["cvss_score"] or "n/a"
        fix  = ", ".join(iss["fixed_in"]) if iss["fixed_in"] else "no fix available"
        lines += [
            f"[{idx}] {iss['severity']}  CVSS {cvss}  —  {iss['cve_id'] or 'no CVE'}",
            f"     Library : {iss['library']} {iss['library_version']} ({iss['language']})",
            f"     Title   : {iss['title']}",
            f"     Fixed in: {fix}",
            "",
        ]

    if ignored:
        lines.append(f"({len(ignored)} ignored issue(s) not shown)")

    return "\n".join(lines)


# ── policy compliance ─────────────────────────────────────────────────────────

@mcp.tool()
def get_policy_status(app_id: str, build_id: str = "") -> str:
    """
    Get overall policy compliance status for a Veracode application.

    Returns a summary showing:
      - Overall policy pass/fail status and policy name
      - SAST score, rating, and open/total flaw counts
      - SCA policy compliance (license violations)
      - Grace period status and breakdown of failure reasons

    Args:
        app_id:   Veracode numeric application ID.
        build_id: Build ID (optional; omit to use the most recent build).

    Returns:
        Formatted policy compliance report.
    """
    client = _client()

    status_info = client.get_build_info(app_id, build_id or None)
    status      = status_info.get("status", "")
    actual_bid  = build_id or status_info.get("build_id", "")

    if status != "Results Ready":
        return (
            f"Scan not complete yet.\n"
            f"  build_id : {actual_bid}\n"
            f"  status   : {status}\n\n"
            "Call get_scan_status to keep polling."
        )

    summary = client.get_policy_summary(actual_bid)
    return client.format_policy_report(summary)


@mcp.tool()
def get_sca_licenses(app_id: str, build_id: str = "", policy_only: bool = False) -> str:
    """
    Retrieve SCA license information for third-party components.

    Returns license details for all dependencies, highlighting any that violate
    the configured policy (e.g. copyleft licenses such as GPL).

    Args:
        app_id:      Veracode numeric application ID.
        build_id:    Build ID (optional; omit to use the most recent build).
        policy_only: If true, only show components that violate license policy.

    Returns:
        Formatted license report showing libraries, their licenses, and
        policy violation status.
    """
    client = _client()

    status_info = client.get_build_info(app_id, build_id or None)
    status      = status_info.get("status", "")
    actual_bid  = build_id or status_info.get("build_id", "")

    if status != "Results Ready":
        return (
            f"Scan not complete yet.\n"
            f"  build_id : {actual_bid}\n"
            f"  status   : {status}\n\n"
            "Call get_scan_status to keep polling."
        )

    components = client.get_sca_components(actual_bid)
    return client.format_sca_licenses_report(components, policy_only=policy_only)


@mcp.tool()
def generate_security_report(
    app_id: str,
    build_id: str = "",
    output_path: str = "",
    app_name: str = "",
) -> str:
    """
    Generate a comprehensive security report in markdown format.

    Creates a full report covering:
      - Policy compliance status with failure reasons
      - SAST findings with details
      - SCA vulnerabilities (CVEs)
      - SCA license violations

    Args:
        app_id:      Veracode numeric application ID.
        build_id:    Build ID (optional; omit to use the most recent build).
        output_path: Optional path to save the report. If omitted the markdown
                     content is returned directly without saving.
        app_name:    Optional application name for the report header.

    Returns:
        Markdown-formatted security report, and file path if saved.
    """
    client = _client()

    status_info = client.get_build_info(app_id, build_id or None)
    status      = status_info.get("status", "")
    actual_bid  = build_id or status_info.get("build_id", "")

    if status != "Results Ready":
        return (
            f"Scan not complete yet.\n"
            f"  build_id : {actual_bid}\n"
            f"  status   : {status}\n\n"
            "Call get_scan_status to keep polling."
        )

    report = client.generate_security_report_markdown(
        app_id=app_id,
        build_id=actual_bid,
        app_name=app_name,
    )

    if output_path:
        from pathlib import Path
        Path(output_path).write_text(report, encoding="utf-8")
        return f"Report saved to: {output_path}\n\n{report}"

    return report


@mcp.tool()
def get_agent_sca_findings(
    cve_id: str = "",
    workspace_name: str = "",
    project_name: str = "",
) -> str:
    """
    Retrieve Agent SCA (SourceClear / repository scan) vulnerability findings.

    This queries the /srcclr/v3 API which covers findings from agent-based and
    repository scans — the same findings visible in the Veracode portal under
    "Type: Repository". These are distinct from the Upload API policy scan
    results returned by get_sca_findings / get_sca_vulnerabilities.

    Use this tool when:
      - A CVE appears in the portal under a repository/agent scan
      - You want to check if a specific CVE affects any project
      - The finding has a branch / PR context

    Args:
        cve_id:         Optional CVE identifier to filter on (e.g. "CVE-2024-12345").
                        Leave blank to retrieve all open findings.
        workspace_name: Optional substring to filter by workspace name.
        project_name:   Optional substring to filter by project name.

    Returns:
        Formatted report of Agent SCA findings with workspace, project, branch,
        affected library, CVSS score, and description.
    """
    client   = _client()
    findings = client.get_agent_sca_findings(
        cve_id=cve_id,
        workspace_name=workspace_name,
        project_name=project_name,
    )
    return client.format_agent_sca_report(findings, cve_id=cve_id)


# ── entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    mcp.run()
