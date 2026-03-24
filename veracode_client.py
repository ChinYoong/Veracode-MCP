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

    # ── policy compliance ──────────────────────────────────────────────────────

    def get_policy_summary(self, build_id: str) -> dict:
        """
        Parse policy compliance information from a detailed report XML.

        Returns a dict with:
          - policy_status: "Pass" or "Did Not Pass"
          - policy_name: Name of the applied policy
          - sast_score: Static analysis score (0-100)
          - sast_rating: Letter rating (A-F)
          - sca_violates_policy: Whether SCA components violate policy
          - sca_components_violated: Number of components violating policy
          - sca_violation_details: List of violating components with reasons
          - grace_period_expired: Whether the grace period has expired
          - total_flaws: Total SAST flaws
          - flaws_not_mitigated: Open SAST flaws
        """
        report_xml = self.get_detailed_report_xml(build_id)
        root = ET.fromstring(report_xml)
        ns = {"vc": _NS_REPORT}

        policy_status         = root.get("policy_compliance_status", "Unknown")
        policy_name           = root.get("policy_name",              "Unknown")
        grace_period_expired  = root.get("grace_period_expired",     "false") == "true"
        total_flaws           = root.get("total_flaws",              "0")
        flaws_not_mitigated   = root.get("flaws_not_mitigated",      "0")

        static_elem = root.find(".//vc:static-analysis", ns)
        sast_score  = static_elem.get("score",  "") if static_elem is not None else ""
        sast_rating = static_elem.get("rating", "") if static_elem is not None else ""

        sca_violates_policy     = False
        sca_components_violated = 0
        sca_violation_details: list[dict] = []

        for elem in root.iter():
            tag = elem.tag.lower()
            if "software_composition_analysis" in tag:
                sca_violates_policy     = elem.get("violate_policy",             "false") == "true"
                sca_components_violated = int(elem.get("components_violated_policy", "0"))
            if "component" in tag and elem.get("component_affects_policy_compliance") == "true":
                violating_licenses = [
                    {
                        "name":        lic.get("name",        ""),
                        "spdx_id":     lic.get("spdx_id",     ""),
                        "risk_rating": lic.get("risk_rating", ""),
                    }
                    for child in elem if "licenses" in child.tag.lower()
                    for lic in child
                    if lic.get("license_affects_policy_compliance") == "true"
                ]
                violated_rules = [
                    rule.get("desc", rule.get("description", ""))
                    for child in elem if "violated_policy_rules" in child.tag.lower()
                    for rule in child
                ]
                sca_violation_details.append({
                    "library":             elem.get("library",  ""),
                    "version":             elem.get("version",  ""),
                    "violating_licenses":  violating_licenses,
                    "violated_rules":      violated_rules,
                })

        return {
            "policy_status":           policy_status,
            "policy_name":             policy_name,
            "sast_score":              sast_score,
            "sast_rating":             sast_rating,
            "sca_violates_policy":     sca_violates_policy,
            "sca_components_violated": sca_components_violated,
            "sca_violation_details":   sca_violation_details,
            "grace_period_expired":    grace_period_expired,
            "total_flaws":             total_flaws,
            "flaws_not_mitigated":     flaws_not_mitigated,
        }

    def format_policy_report(self, summary: dict) -> str:
        """Format a get_policy_summary result as a readable plain-text report."""
        risk_names = {"1": "Low", "2": "Medium", "3": "High", "4": "High", "5": "Critical"}
        status_icon = "PASS" if summary["policy_status"] == "Pass" else "FAIL"

        lines = [
            "=" * 70,
            f"  POLICY COMPLIANCE: {status_icon}",
            "=" * 70,
            "",
            f"  Policy: {summary['policy_name']}",
            f"  Status: {summary['policy_status']}",
            "",
            "  SAST (Static Analysis):",
            f"    Score: {summary['sast_score']}/100 (Rating: {summary['sast_rating']})",
            f"    Flaws: {summary['flaws_not_mitigated']} open / {summary['total_flaws']} total",
            "",
            "  SCA (Software Composition Analysis):",
            f"    Violates Policy: {'Yes' if summary['sca_violates_policy'] else 'No'}",
            f"    Components Violated: {summary['sca_components_violated']}",
            "",
            f"  Grace Period Expired: {'Yes' if summary['grace_period_expired'] else 'No'}",
            "",
        ]

        if summary["policy_status"] != "Pass":
            lines += ["  " + "-" * 68, "  FAILURE REASONS:", "  " + "-" * 68]
            if summary["sca_violates_policy"] and summary.get("sca_violation_details"):
                lines.append("")
                lines.append("  SCA LICENSE VIOLATIONS:")
                for detail in summary["sca_violation_details"]:
                    lines.append(f"    - {detail['library']} v{detail['version']}")
                    for rule in detail.get("violated_rules", []):
                        lines.append(f"        Rule: {rule}")
                    for lic in detail.get("violating_licenses", []):
                        risk = risk_names.get(lic.get("risk_rating", ""), lic.get("risk_rating", ""))
                        lines.append(f"        License: {lic['name']} ({lic['spdx_id']}) - Risk: {risk}")
            elif summary["sca_violates_policy"]:
                lines.append(f"    - SCA: {summary['sca_components_violated']} component(s) violate license policy")
            if summary["grace_period_expired"]:
                lines += ["", "  GRACE PERIOD:", "    - Grace period has expired for open findings"]
            lines.append("")

        return "\n".join(lines)

    # ── SCA components & license compliance ────────────────────────────────────

    def get_sca_components(self, build_id: str) -> list[dict]:
        """
        Parse SCA component data (including licenses) from a detailed report.

        Returns a list of dicts containing library, version, vulnerabilities,
        licenses (with policy status), and violated policy rules.
        """
        report_xml = self.get_detailed_report_xml(build_id)
        root = ET.fromstring(report_xml)

        components = []
        for elem in root.iter():
            if "component" not in elem.tag.lower() or not elem.get("library"):
                continue

            licenses: list[dict] = []
            for child in elem:
                if "licenses" in child.tag.lower():
                    for lic in child:
                        licenses.append({
                            "name":           lic.get("name",         ""),
                            "spdx_id":        lic.get("spdx_id",      ""),
                            "risk_rating":    lic.get("risk_rating",  ""),
                            "affects_policy": lic.get("license_affects_policy_compliance", "false") == "true",
                        })
                elif "license" in child.tag.lower():
                    licenses.append({
                        "name":           child.get("name",         ""),
                        "spdx_id":        child.get("spdx_id",      ""),
                        "risk_rating":    child.get("risk_rating",  ""),
                        "affects_policy": child.get("license_affects_policy_compliance", "false") == "true",
                    })

            violated_rules = [
                {
                    "type":        rule.get("type",  ""),
                    "description": rule.get("desc",  rule.get("description", "")),
                    "value":       rule.get("value", ""),
                }
                for child in elem if "violated_policy_rules" in child.tag.lower()
                for rule in child
            ]

            components.append({
                "library":        elem.get("library",      ""),
                "version":        elem.get("version",      ""),
                "file_name":      elem.get("file_name",    ""),
                "vulnerabilities": int(elem.get("vulnerabilities", "0")),
                "max_cvss_score": elem.get("max_cvss_score", ""),
                "licenses":       licenses,
                "affects_policy": elem.get("component_affects_policy_compliance", "false") == "true",
                "violated_rules": violated_rules,
            })

        return components

    def format_sca_licenses_report(
        self, components: list[dict], policy_only: bool = False
    ) -> str:
        """Format SCA license information as a readable report."""
        if policy_only:
            components = [c for c in components if c["affects_policy"]]

        if not components:
            return "No SCA license issues found." if policy_only else "No SCA components found."

        risk_names = {"1": "Low", "2": "Medium", "3": "High", "4": "High", "5": "Critical"}
        policy_violations = [c for c in components if c["affects_policy"]]

        lines = [
            "=" * 70,
            "  SCA LICENSE REPORT",
            f"  Total Components: {len(components)}",
            f"  Policy Violations: {len(policy_violations)}",
            "=" * 70,
            "",
        ]

        if policy_violations:
            lines += ["POLICY VIOLATIONS:", "-" * 70]
            for c in policy_violations:
                lines.append(f"\n  {c['library']} v{c['version']}")
                for rule in c.get("violated_rules", []):
                    lines.append(f"    VIOLATION: {rule['description']} (Rule: {rule['type']})")
                if c["licenses"]:
                    lines.append("    Licenses:")
                    for lic in c["licenses"]:
                        risk = risk_names.get(lic.get("risk_rating", ""), lic.get("risk_rating", ""))
                        flag = " [VIOLATES POLICY]" if lic.get("affects_policy") else ""
                        lines.append(f"      - {lic['name']} ({lic['spdx_id']}) - Risk: {risk}{flag}")
                lines.append("")

        if not policy_only and len(components) > len(policy_violations):
            lines += ["", "ALL COMPONENTS:", "-" * 50]
            for c in components:
                if c["affects_policy"]:
                    continue
                lic_str = ", ".join(l["name"] for l in c["licenses"]) if c["licenses"] else "Unknown"
                vuln_str = f" [{c['vulnerabilities']} vulns]" if c["vulnerabilities"] else ""
                lines.append(f"  {c['library']} v{c['version']}: {lic_str}{vuln_str}")

        return "\n".join(lines)

    # ── markdown security report ───────────────────────────────────────────────

    def generate_security_report_markdown(
        self,
        app_id: str,
        build_id: str,
        app_name: str = "",
    ) -> str:
        """
        Generate a comprehensive security report in markdown format.

        Covers policy compliance, SAST findings, SCA vulnerabilities, and
        SCA license violations in a single markdown document.
        """
        import re
        from datetime import datetime

        risk_names = {"1": "Low", "2": "Medium", "3": "High", "4": "High", "5": "Critical"}

        def sanitize_text(text: str) -> str:
            text = text.replace("\r\n", "\n").replace("\r", "\n")
            text = "\n".join(line.rstrip() for line in text.split("\n"))
            def wrap_url(match):
                prefix = match.group(1) or ""
                url    = match.group(2)
                suffix = match.group(3) or ""
                if prefix == "(" and suffix == ")":
                    return f"(<{url}>)"
                return f"{prefix}<{url}>{suffix}"
            text = re.sub(r'(\()?(?<!<)(https?://[^\s<>\[\]()]+)(\))?', wrap_url, text)
            return text

        policy_summary  = self.get_policy_summary(build_id)
        report_xml      = self.get_detailed_report_xml(build_id)
        sast_findings   = self.parse_findings(report_xml)
        sca_components  = self.get_sca_components(build_id)
        # Fetch SCA CVEs via workspace REST API if workspace tools are available,
        # or fall back to the XML-parsed SCA findings.
        sca_vulns_xml   = self.parse_sca_findings(report_xml)

        policy_violating = [c for c in sca_components if c["affects_policy"]]

        title = app_name or f"Application {app_id}"
        lines = [
            f"# {title} - Security Report",
            "",
            f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"**Build ID:** {build_id}",
            "",
            "## Policy Status",
            "",
            f"- **Overall Status:** {'PASS' if policy_summary['policy_status'] == 'Pass' else 'FAIL'}",
            f"- **Policy:** {policy_summary['policy_name']}",
            f"- **SAST Score:** {policy_summary['sast_score']}/100 ({policy_summary['sast_rating']})",
            f"- **SAST Flaws:** {policy_summary['flaws_not_mitigated']} open / {policy_summary['total_flaws']} total",
            f"- **SCA Violations:** {policy_summary['sca_components_violated']} components",
            f"- **Grace Period:** {'Expired' if policy_summary['grace_period_expired'] else 'Active'}",
            "",
        ]

        if policy_summary["policy_status"] != "Pass":
            lines += ["### Failure Reasons", ""]
            if policy_summary.get("sca_violation_details"):
                lines += [
                    "**SCA License Violations:**", "",
                    "| Library | Violating License | Risk | Rule |",
                    "| ------- | ----------------- | ---- | ---- |",
                ]
                for detail in policy_summary["sca_violation_details"]:
                    for lic in detail.get("violating_licenses", []):
                        risk = risk_names.get(lic.get("risk_rating", ""), lic.get("risk_rating", ""))
                        rule = (detail.get("violated_rules") or [""])[0]
                        lines.append(
                            f"| {detail['library']} v{detail['version']} "
                            f"| {lic['name']} ({lic['spdx_id']}) | {risk} | {rule} |"
                        )
                lines.append("")
            if policy_summary["grace_period_expired"]:
                lines += ["**Grace Period:** Expired for open findings", ""]

        # SAST Findings
        lines += ["## SAST Findings", ""]
        if sast_findings:
            lines += [f"Total: **{len(sast_findings)}** findings", ""]
            lines += [
                "| # | Severity | CWE | Category | File | Line |",
                "| - | -------- | --- | -------- | ---- | ---- |",
            ]
            for idx, f in enumerate(sast_findings, 1):
                if "error" in f:
                    continue
                flag = " [POLICY]" if f.get("affects_policy") == "true" else ""
                lines.append(
                    f"| {idx} | {f['severity_name']}{flag} | CWE-{f['cweid']} "
                    f"| {f['category']} | `{f['source_file']}` | {f['line']} |"
                )
            lines.append("")
            lines += ["### Finding Details", ""]
            for idx, f in enumerate(sast_findings, 1):
                if "error" in f:
                    continue
                desc = sanitize_text(f['description'][:500] + ("..." if len(f['description']) > 500 else ""))
                lines += [
                    f"#### [{idx}] CWE-{f['cweid']}: {f['category']}", "",
                    f"- **Severity:** {f['severity_name']} (Level {f['severity']})",
                    f"- **File:** `{f['source_file']}:{f['line']}`",
                    f"- **Policy Violation:** {f.get('affects_policy', 'false')}",
                    f"- **Remediation Effort:** {f['remediation_effort']}",
                    "", "**Description:**", "", f"> {desc}", "",
                ]
        else:
            lines += ["No SAST findings.", ""]

        # SCA Vulnerabilities (from XML)
        lines += ["## SCA Vulnerabilities", ""]
        if sca_vulns_xml:
            lines += [f"Total: **{len(sca_vulns_xml)}** vulnerabilities", ""]
            lines += [
                "| Library | Version | CVEs | Max CVSS |",
                "| ------- | ------- | ---- | -------- |",
            ]
            for c in sca_vulns_xml:
                cve_list = ", ".join(c.get("cves", [])) or "—"
                lines.append(f"| {c['library']} | {c['version']} | {cve_list} | {c.get('max_cvss_score', '')} |")
            lines.append("")
        else:
            lines += ["No SCA vulnerabilities found.", ""]

        # SCA License Issues
        lines += ["## SCA License Issues", ""]
        if policy_violating:
            lines.append(f"Total: **{len(policy_violating)}** components with license violations")
            lines.append("")
            for c in policy_violating:
                lines += [f"### {c['library']} v{c['version']}", ""]
                for rule in c.get("violated_rules", []):
                    lines.append(f"**Violation:** {rule['description']} (Rule: {rule['type']})")
                lines.append("")
                lines += [
                    "| License | SPDX ID | Risk | Violates Policy |",
                    "| ------- | ------- | ---- | --------------- |",
                ]
                for lic in c.get("licenses", []):
                    risk    = risk_names.get(lic.get("risk_rating", ""), lic.get("risk_rating", ""))
                    violates = "Yes" if lic.get("affects_policy") else "No"
                    lines.append(f"| {lic['name']} | {lic['spdx_id']} | {risk} | {violates} |")
                lines.append("")
        else:
            lines += ["No license policy violations.", ""]

        return "\n".join(lines)

    # ── Agent SCA (SourceClear) findings ──────────────────────────────────────

    def get_agent_sca_findings(
        self,
        cve_id: str = "",
        workspace_name: str = "",
        project_name: str = "",
    ) -> list[dict]:
        """
        Fetch Agent SCA (SourceClear) vulnerability findings.

        Queries the /srcclr/v3 REST API which covers repository/agent scans
        — distinct from the Upload API policy scan results.

        Args:
            cve_id:         Optional CVE to filter on (e.g. "CVE-2024-12345").
            workspace_name: Optional workspace name substring filter.
            project_name:   Optional project name substring filter.

        Returns a list of finding dicts with workspace, project, branch, cve_id,
        cvss_score, severity, library, version, and description.
        """
        try:
            workspace_data = self._get_rest("/srcclr/v3/workspaces", params={"size": 100})
        except requests.HTTPError as e:
            return [{"error": f"Failed to list workspaces: {e}"}]

        workspaces = workspace_data.get("_embedded", {}).get("workspaces", [])
        if workspace_name:
            workspaces = [w for w in workspaces if workspace_name.lower() in w.get("name", "").lower()]
        if not workspaces:
            return [{"error": "No matching workspaces found."}]

        all_findings: list[dict] = []

        for workspace in workspaces:
            ws_id   = workspace.get("id",   "")
            ws_name = workspace.get("name", "")
            params: dict = {"size": 500}
            if cve_id:
                params["cve"] = cve_id
            try:
                issues_data = self._get_rest(
                    f"/srcclr/v3/workspaces/{ws_id}/issues",
                    params=params,
                )
            except requests.HTTPError:
                continue

            for item in issues_data.get("_embedded", {}).get("issues", []):
                issue   = item.get("issue", item)
                library = item.get("library", {})
                project = item.get("project", {})
                cve_obj    = issue.get("cve") or {}
                cve_name   = (
                    issue.get("cve_id") or cve_obj.get("cveId") or cve_obj.get("name") or ""
                )
                cvss_score = (
                    cve_obj.get("cvssScore") or cve_obj.get("score")
                    or issue.get("cvssScore") or ""
                )
                finding = {
                    "workspace":   ws_name,
                    "project":     project.get("name",    item.get("project_name", "")),
                    "branch":      project.get("branch",  item.get("branch",       "")),
                    "cve_id":      cve_name,
                    "cvss_score":  str(cvss_score),
                    "severity":    issue.get("severity") or cve_obj.get("severity") or "",
                    "library":     library.get("name",    item.get("library_name", "")),
                    "version":     library.get("version", item.get("version",      "")),
                    "description": (issue.get("description") or "")[:500],
                    "ignored":     item.get("ignored", False),
                    "fixed":       item.get("fixed",   False),
                    "scan_id":     str(item.get("scan_id") or issue.get("scan_id") or ""),
                }
                all_findings.append(finding)

        if project_name:
            all_findings = [f for f in all_findings if project_name.lower() in f.get("project", "").lower()]

        all_findings.sort(
            key=lambda f: float(f["cvss_score"]) if f.get("cvss_score") else 0,
            reverse=True,
        )
        return all_findings

    def format_agent_sca_report(self, findings: list[dict], cve_id: str = "") -> str:
        """Format Agent SCA findings as a readable plain-text report."""
        if not findings:
            target = f" for {cve_id}" if cve_id else ""
            return f"No Agent SCA findings found{target}."
        if findings and "error" in findings[0]:
            return f"Error: {findings[0]['error']}"

        header = f"  AGENT SCA FINDINGS REPORT{f'  —  {cve_id}' if cve_id else ''}"
        lines = [
            "=" * 70,
            header,
            f"  Total: {len(findings)}",
            "=" * 70,
            "",
        ]
        for idx, f in enumerate(findings, start=1):
            flags    = (["IGNORED"] if f.get("ignored") else []) + (["FIXED"] if f.get("fixed") else [])
            flag_str = f"  [{', '.join(flags)}]" if flags else ""
            lines += [
                f"[{idx}] {f['cve_id']} (CVSS: {f['cvss_score']}) — {f['severity']}{flag_str}",
                f"     Library    : {f['library']} {f['version']}",
                f"     Workspace  : {f['workspace']}",
                f"     Project    : {f['project']}",
                f"     Branch     : {f['branch']}",
            ]
            if f.get("scan_id"):
                lines.append(f"     Scan ID    : {f['scan_id']}")
            if f.get("description"):
                desc = f['description']
                lines.append(f"     Description: {desc[:200]}{'...' if len(desc) > 200 else ''}")
            lines.append("")
        return "\n".join(lines)
