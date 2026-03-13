"""
Veracode API client.

Covers:
  - XML Upload API  (analysiscenter.veracode.com/api/5.0/)
    uploadfile.do, createapp.do, getapplist.do,
    beginprescan.do, getbuildinfo.do, detailedreport.do
  - REST appsec API (api.veracode.com/appsec/)
    GET /v1/applications  (resolve GUID from legacy app_id)

Authentication uses Veracode HMAC-SHA-256 via the official
veracode-api-signing package (RequestsAuthPluginVeracodeHMAC).
"""

import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional

import requests
from veracode_api_signing.plugin_requests import RequestsAuthPluginVeracodeHMAC

# ── namespace constants ───────────────────────────────────────────────────────
_NS_APPLIST   = "https://analysiscenter.veracode.com/schema/2.0/applist"
_NS_APPINFO   = "https://analysiscenter.veracode.com/schema/2.0/appinfo"
_NS_BUILDINFO = "https://analysiscenter.veracode.com/schema/4.0/buildinfo"
_NS_REPORT    = "https://www.veracode.com/schema/reports/export/1.0"


_SEVERITY_NAMES = {
    "0": "Informational",
    "1": "Very Low",
    "2": "Low",
    "3": "Medium",
    "4": "High",
    "5": "Very High",
}


def _xml_attr(element: Optional[ET.Element], *attr_names: str) -> str:
    """Return the first matching attribute from an Element, or empty string."""
    if element is None:
        return ""
    for name in attr_names:
        val = element.get(name)
        if val is not None:
            return val
    return ""


def _ns_find(element: ET.Element, tag: str) -> Optional[ET.Element]:
    """
    Find a child element by tag, automatically detecting the namespace from the
    element's own tag so we never need to hardcode namespace URIs.

    Falls back to a no-namespace search if detection fails.
    """
    if element is None:
        return None
    # Extract namespace from the parent element's tag e.g. "{https://...}buildinfo"
    m = re.match(r"\{([^}]+)\}", element.tag)
    ns = m.group(1) if m else None
    if ns:
        result = element.find(f"{{{ns}}}{tag}")
        if result is not None:
            return result
    # Fallback: search without namespace (handles responses with no/different NS)
    return element.find(f".//{tag}")


class VeracodeClient:
    """Thin wrapper around the Veracode Upload XML API and appsec REST API."""

    XML_BASE  = "https://analysiscenter.veracode.com/api/5.0"
    REST_BASE = "https://api.veracode.com"

    def __init__(self, api_id: str, api_key: str) -> None:
        self._auth = RequestsAuthPluginVeracodeHMAC(
            api_key_id=api_id, api_key_secret=api_key
        )

    # ── helpers ───────────────────────────────────────────────────────────────

    def _get_xml(self, endpoint: str, params: dict = None) -> ET.Element:
        url = f"{self.XML_BASE}/{endpoint}"
        resp = requests.get(url, params=params or {}, auth=self._auth, timeout=60)
        resp.raise_for_status()
        return ET.fromstring(resp.text)

    def _post_xml(self, endpoint: str, params: dict = None, files: dict = None) -> ET.Element:
        url = f"{self.XML_BASE}/{endpoint}"
        resp = requests.post(
            url, params=params or {}, files=files, auth=self._auth, timeout=120
        )
        resp.raise_for_status()
        return ET.fromstring(resp.text)

    def _get_rest(self, path: str, params: dict = None) -> dict:
        url = f"{self.REST_BASE}{path}"
        resp = requests.get(url, params=params or {}, auth=self._auth, timeout=60)
        resp.raise_for_status()
        return resp.json()

    # ── applications ──────────────────────────────────────────────────────────

    def list_applications(self) -> list[dict]:
        """Return all applications visible to the API credentials."""
        root = self._get_xml("getapplist.do")
        apps = []
        for app in root.findall(f"{{{_NS_APPLIST}}}app"):
            apps.append(
                {
                    "app_id":   app.get("app_id", ""),
                    "app_name": app.get("app_name", ""),
                }
            )
        # Fallback: no namespace (older API versions)
        if not apps:
            for app in root.findall(".//app"):
                apps.append(
                    {"app_id": app.get("app_id", ""), "app_name": app.get("app_name", "")}
                )
        return apps

    def create_application(
        self,
        app_name: str,
        business_criticality: str = "High",
    ) -> dict:
        """Create a new application and return its app_id and app_name."""
        root = self._post_xml(
            "createapp.do",
            params={"app_name": app_name, "business_criticality": business_criticality},
        )
        return {
            "app_id":   root.get("app_id", ""),
            "app_name": root.get("app_name", app_name),
        }

    def get_app_guid(self, app_id: str) -> Optional[str]:
        """Resolve a numeric legacy app_id to a REST GUID (used for findings REST API)."""
        data  = self._get_rest("/appsec/v1/applications", params={"legacy_id": app_id})
        apps  = data.get("_embedded", {}).get("applications", [])
        return apps[0].get("guid") if apps else None

    # ── uploads & scanning ────────────────────────────────────────────────────

    def upload_file(self, app_id: str, file_path: str) -> dict:
        """Upload a ZIP (or any artifact) to an application's current build."""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        with path.open("rb") as fh:
            root = self._post_xml(
                "uploadfile.do",
                params={"app_id": app_id},
                files={"file": (path.name, fh, "application/zip")},
            )

        return {
            "app_id":   root.get("app_id", app_id),
            "build_id": root.get("build_id", ""),
            "file_name": root.get("file_name", path.name),
        }

    def begin_prescan(self, app_id: str, auto_scan: bool = True) -> dict:
        """Start a pre-scan (and full scan when auto_scan=True) for the latest build."""
        root = self._post_xml(
            "beginprescan.do",
            params={"app_id": app_id, "auto_scan": "true" if auto_scan else "false"},
        )
        return {
            "app_id":   root.get("app_id", app_id),
            "build_id": root.get("build_id", ""),
        }

    # ── build / status ────────────────────────────────────────────────────────

    def get_build_info(self, app_id: str, build_id: Optional[str] = None) -> dict:
        """
        Return status information for a build.

        Veracode status progression (Upload API):
          Pre-Scan Submitted → Pre-Scan Success → Scan In Process → Results Ready

        Returns a dict with keys:
          app_id, build_id, version, status, results_ready, published_date
        """
        params: dict = {"app_id": app_id}
        if build_id:
            params["build_id"] = build_id

        # Fetch raw XML and detect namespace from root element dynamically so
        # we never rely on hardcoded namespace URIs that may change between
        # API versions.
        url  = f"{self.XML_BASE}/getbuildinfo.do"
        resp = requests.get(url, params=params, auth=self._auth, timeout=60)
        resp.raise_for_status()
        root = ET.fromstring(resp.text)

        # root tag is e.g. "{https://...}buildinfo" — find <build> inside it
        build_elem    = _ns_find(root, "build")
        analysis_elem = _ns_find(build_elem, "analysis_unit") if build_elem is not None else None

        # Primary status: analysis_unit[@status]
        status = _xml_attr(analysis_elem, "status")

        # Fallback: if analysis_unit is missing but build[@results_ready]="true"
        if not status:
            results_ready_flag = _xml_attr(build_elem, "results_ready")
            if results_ready_flag == "true":
                status = "Results Ready"

        return {
            "app_id":         app_id,
            "build_id":       _xml_attr(build_elem, "build_id"),
            "version":        _xml_attr(build_elem, "version"),
            "status":         status,
            "results_ready":  _xml_attr(build_elem, "results_ready"),
            "published_date": _xml_attr(build_elem, "published_date"),
        }

    # ── reports & findings ────────────────────────────────────────────────────

    def get_detailed_report_xml(self, build_id: str) -> str:
        """Download the raw detailed-report XML for a completed build."""
        url  = f"{self.XML_BASE}/detailedreport.do"
        resp = requests.get(
            url, params={"build_id": build_id}, auth=self._auth, timeout=120
        )
        resp.raise_for_status()
        return resp.text

    def parse_findings(self, report_xml: str) -> list[dict]:
        """
        Parse a Veracode detailed-report XML into a list of finding dicts.

        Each dict contains:
          severity, severity_name, cweid, category, source_file, line,
          description, remediation_effort, flaw_id
        """
        try:
            root = ET.fromstring(report_xml)
        except ET.ParseError as exc:
            return [{"error": f"Failed to parse XML: {exc}"}]

        ns       = {"vc": _NS_REPORT}
        findings: list[dict] = []

        for sev_elem in root.findall(".//vc:severity", ns):
            sev_level = sev_elem.get("level", "0")
            for flaw in sev_elem.findall(".//vc:flaw", ns):
                src_path = flaw.get("sourcefilepath", "")
                src_file = flaw.get("sourcefile",     "")
                findings.append(
                    {
                        "flaw_id":            flaw.get("issueid",          ""),
                        "severity":           sev_level,
                        "severity_name":      _SEVERITY_NAMES.get(sev_level, "Unknown"),
                        "cweid":              flaw.get("cweid",             ""),
                        "category":           flaw.get("categoryname",      ""),
                        "source_file":        (src_path + src_file).strip("/\\"),
                        "line":               flaw.get("line",              ""),
                        "description":        flaw.get("description",       ""),
                        "remediation_effort": flaw.get("remediationeffort", ""),
                        "exploit_level":      flaw.get("exploitLevel",      ""),
                        "affects_policy":     flaw.get("affects_policy_compliance", ""),
                    }
                )

        # Sort by severity descending, then by source file for readability
        findings.sort(key=lambda f: (-int(f["severity"]), f["source_file"], f["line"]))
        return findings

    def format_findings_report(self, findings: list[dict], build_id: str = "") -> str:
        """
        Render a plain-text findings summary that Cursor can parse and act on.
        """
        if not findings:
            return "No findings returned — scan may still be in progress or no issues found."

        lines = [
            "=" * 70,
            f"  VERACODE FINDINGS REPORT   build_id={build_id}",
            f"  Total findings: {len(findings)}",
            "=" * 70,
            "",
        ]

        for idx, f in enumerate(findings, start=1):
            if "error" in f:
                lines.append(f"[ERROR] {f['error']}")
                continue

            lines += [
                f"[{idx}] {f['severity_name']} (severity {f['severity']}) — "
                f"CWE-{f['cweid']}: {f['category']}",
                f"     File   : {f['source_file']}  line {f['line']}",
                f"     Exploit: {f['exploit_level']}   "
                f"Policy violation: {f['affects_policy']}   "
                f"Remediation effort: {f['remediation_effort']}",
                f"     Detail : {f['description']}",
                "",
            ]

        return "\n".join(lines)

    # ── SCA (Software Composition Analysis) — report parsing ──────────────────

    def parse_sca_findings(self, report_xml: str) -> list[dict]:
        """
        Parse SCA vulnerable components from a Veracode detailed-report XML.

        The <software_composition_analysis> section is present when SCA is
        enabled for the application.  Each returned dict contains:
          file_name, vendor, library, version, sha1, affects_policy,
          vulnerabilities (list of CVE dicts), licenses (list of license dicts)
        """
        try:
            root = ET.fromstring(report_xml)
        except ET.ParseError as exc:
            return [{"error": f"Failed to parse XML: {exc}"}]

        ns = {"vc": _NS_REPORT}
        findings: list[dict] = []

        sca_elem = root.find(".//vc:software_composition_analysis", ns)
        if sca_elem is None:
            sca_elem = root.find(".//software_composition_analysis")
        if sca_elem is None:
            return []

        components = sca_elem.findall("vc:vulnerable_components/vc:component", ns)
        if not components:
            components = sca_elem.findall(".//component")

        for comp in components:
            vulns: list[dict] = []
            vuln_elems = comp.findall("vc:vulnerabilities/vc:vulnerability", ns)
            if not vuln_elems:
                vuln_elems = comp.findall(".//vulnerability")
            for vuln in vuln_elems:
                vulns.append({
                    "cve_id":        vuln.get("cve_id",       ""),
                    "cvss_score":    vuln.get("cvss_score",   ""),
                    "severity":      vuln.get("severity",     ""),
                    "severity_desc": vuln.get("severity_desc", ""),
                    "cwe_id":        vuln.get("cwe_id",       ""),
                    "title":         vuln.get("title",        ""),
                    "description":   vuln.get("description",  ""),
                })

            licenses: list[dict] = []
            lic_elems = comp.findall("vc:licenses/vc:license", ns)
            if not lic_elems:
                lic_elems = comp.findall(".//license")
            for lic in lic_elems:
                licenses.append({
                    "name":        lic.get("name",        ""),
                    "spdx_id":     lic.get("spdx_id",     ""),
                    "license_url": lic.get("license_url", ""),
                    "risk_rating": lic.get("risk_rating", ""),
                })

            findings.append({
                "file_name":       comp.get("file_name",  ""),
                "vendor":          comp.get("vendor",     ""),
                "library":         comp.get("library",    ""),
                "version":         comp.get("version",    ""),
                "sha1":            comp.get("sha1",       ""),
                "affects_policy":  comp.get("component_affects_policy_compliance", ""),
                "vulnerabilities": vulns,
                "licenses":        licenses,
            })

        # Policy-violating components first, then by descending CVE count
        findings.sort(key=lambda c: (
            0 if c["affects_policy"] == "true" else 1,
            -len(c["vulnerabilities"]),
        ))
        return findings

    def format_sca_findings_report(self, components: list[dict], build_id: str = "") -> str:
        """Render a plain-text SCA findings summary."""
        if not components:
            return (
                "No SCA findings — SCA may not be enabled for this application "
                "or no vulnerable third-party components were detected."
            )

        total_vulns = sum(len(c["vulnerabilities"]) for c in components)
        lines = [
            "=" * 70,
            f"  VERACODE SCA REPORT   build_id={build_id}",
            f"  Vulnerable components: {len(components)}   Total CVEs: {total_vulns}",
            "=" * 70,
            "",
        ]

        for idx, comp in enumerate(components, start=1):
            if "error" in comp:
                lines.append(f"[ERROR] {comp['error']}")
                continue

            policy_flag = "  *** POLICY VIOLATION ***" if comp["affects_policy"] == "true" else ""
            lines += [
                f"[{idx}] {comp['library']} {comp['version']} ({comp['vendor']}){policy_flag}",
                f"     File   : {comp['file_name']}",
            ]

            if comp["licenses"]:
                lic_str = ", ".join(
                    f"{lic['name']} [{lic['risk_rating']}]" if lic.get("risk_rating") else lic["name"]
                    for lic in comp["licenses"]
                )
                lines.append(f"     License: {lic_str}")

            if comp["vulnerabilities"]:
                lines.append(f"     CVEs ({len(comp['vulnerabilities'])}):")
                for v in comp["vulnerabilities"]:
                    sev = (
                        f"{v['severity_desc']} (CVSS {v['cvss_score']})"
                        if v.get("severity_desc")
                        else f"CVSS {v['cvss_score']}"
                    )
                    detail = (v["title"] or v["description"])[:80]
                    lines.append(f"       • {v['cve_id']}  {sev}  —  {detail}")

            lines.append("")

        return "\n".join(lines)

    # ── SCA REST API — workspaces / projects / vulnerabilities ────────────────

    def list_sca_workspaces(self) -> list[dict]:
        """Return all SCA workspaces visible to the API credentials."""
        workspaces: list[dict] = []
        page = 0
        while True:
            data = self._get_rest("/srcclr/v3/workspaces", params={"page": page, "size": 50})
            for ws in data.get("_embedded", {}).get("workspaces", []):
                workspaces.append({
                    "id":      ws.get("id",      ""),
                    "name":    ws.get("name",    ""),
                    "site_id": ws.get("site_id", ""),
                })
            page_info = data.get("page", {})
            if page + 1 >= page_info.get("total_pages", 1):
                break
            page += 1
        return workspaces

    def list_sca_projects(self, workspace_id: str) -> list[dict]:
        """Return all SCA projects in a workspace."""
        projects: list[dict] = []
        page = 0
        while True:
            data = self._get_rest(
                f"/srcclr/v3/workspaces/{workspace_id}/projects",
                params={"page": page, "size": 50},
            )
            for proj in data.get("_embedded", {}).get("projects", []):
                projects.append({
                    "id":             proj.get("id",             ""),
                    "name":           proj.get("name",           ""),
                    "site_id":        proj.get("site_id",        ""),
                    "last_scan_date": proj.get("last_scan_date", ""),
                    "issue_counts":   proj.get("issue_counts",   {}),
                })
            page_info = data.get("page", {})
            if page + 1 >= page_info.get("total_pages", 1):
                break
            page += 1
        return projects

    def get_sca_vulnerabilities(
        self,
        workspace_id: str,
        project_id: str = "",
        page_size: int = 100,
    ) -> list[dict]:
        """
        Return SCA vulnerability issues for a workspace or a specific project.

        Each returned dict contains:
          issue_id, cve_id, cvss_score, cvss3_score, severity,
          title, library, library_version, language, ignored, fixed_in
        """
        if project_id:
            url = f"/srcclr/v3/workspaces/{workspace_id}/projects/{project_id}/issues"
        else:
            url = f"/srcclr/v3/workspaces/{workspace_id}/issues"

        issues: list[dict] = []
        page = 0
        while True:
            data = self._get_rest(url, params={"page": page, "size": page_size, "type": "vulnerability"})
            for issue in data.get("_embedded", {}).get("issues", []):
                vuln = issue.get("vulnerability", {})
                libs = issue.get("libraries", [])
                lib  = libs[0] if libs else {}
                lib_ver = lib.get("version", {})
                issues.append({
                    "issue_id":        issue.get("id",       ""),
                    "cve_id":          vuln.get("cve",       ""),
                    "cvss_score":      vuln.get("cvss_score",  ""),
                    "cvss3_score":     vuln.get("cvss3_score", ""),
                    "severity":        issue.get("severity",   ""),
                    "title":           vuln.get("title",       ""),
                    "library":         lib.get("name",         ""),
                    "library_version": lib_ver.get("version",  "") if isinstance(lib_ver, dict) else str(lib_ver),
                    "language":        lib.get("language",     ""),
                    "ignored":         issue.get("ignored",    False),
                    "fixed_in":        vuln.get("fixed_in_versions", []),
                })
            page_info = data.get("page", {})
            if page + 1 >= page_info.get("total_pages", 1):
                break
            page += 1
        return issues
