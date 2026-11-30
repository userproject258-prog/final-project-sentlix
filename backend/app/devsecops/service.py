import uuid
import subprocess
import json
import os
import re
import sys
import shutil
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any
from app.models.core import PipelineRun, PipelineScanDetail, AuditReport, AuditFinding, Alert
from sqlmodel import Session, select
from app.database import engine


BACKEND_DIR = Path(__file__).resolve().parents[2]
BACKEND_SOURCE = BACKEND_DIR / "app"


def _scanner_executable(name: str) -> str | None:
    for directory in (Path(sys.executable).parent, BACKEND_DIR / "venv" / "bin"):
        candidate = directory / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def _scan_file(path: object, scope: Path) -> str | None:
    if not isinstance(path, str) or not path or not path.isprintable():
        return None
    try:
        resolved = (scope / path).resolve()
        if resolved.is_relative_to(scope):
            return resolved.relative_to(BACKEND_DIR).as_posix()
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def _rule_id(value: object) -> str | None:
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value):
        return value
    return None


def _finding(
    *, rule: object, title: object, severity: object, path: object, line: object, scope: Path,
    confidence: object = None,
) -> dict[str, Any]:
    rule_id = _rule_id(rule)
    return {
        "rule_id": rule_id,
        "title": " ".join(title.split())[:160] if isinstance(title, str) and title.strip() else rule_id,
        "severity": severity if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else None,
        "confidence": confidence if confidence in ("HIGH", "MEDIUM", "LOW") else None,
        "path": _scan_file(path, scope),
        "line": line if type(line) is int and line > 0 else None,
    }


def run_real_sast_scan() -> Dict[str, Any]:
    """Run Bandit on the backend application and retain location-only findings."""
    scan = {"engine": "Bandit", "scope": "Backend Python application source"}
    executable = _scanner_executable("bandit")
    if not executable:
        return {**scan, "status": "NOT RUN", "reason": "Scanner is not installed"}
    try:
        proc = subprocess.run(
            [executable, "-r", str(BACKEND_SOURCE), "-f", "json"],
            capture_output=True, text=True, timeout=120,
        )
        if proc.returncode not in (0, 1):
            return {**scan, "status": "ERROR", "reason": "Bandit could not complete the scan."}
        data = json.loads(proc.stdout)
        if not isinstance(data, dict) or not isinstance(data.get("metrics"), dict):
            raise ValueError("Invalid Bandit report")
        metrics = data["metrics"].get("_totals")
        errors = data.get("errors")
        results = data.get("results")
        if not isinstance(metrics, dict) or not isinstance(errors, list) or not isinstance(results, list):
            raise ValueError("Incomplete Bandit report")
        high_sev = metrics.get("SEVERITY.HIGH", 0)
        med_sev = metrics.get("SEVERITY.MEDIUM", 0)
        files_scanned = len(data["metrics"]) - 1
        findings = [
            _finding(
                rule=item["test_id"], title=item["test_name"].replace("_", " "),
                severity=item["issue_severity"], confidence=item["issue_confidence"],
                path=item["filename"], line=item["line_number"], scope=BACKEND_SOURCE,
            )
            for item in results
        ]
        reason = "Bandit could not scan every Python file." if errors else (
            "Bandit did not scan any Python files." if not files_scanned else None
        )
        status = "FAILED" if high_sev > 0 else "INCOMPLETE" if reason else "WARNING" if med_sev > 0 else "PASSED"
        return {
            **scan, "status": status, "reason": reason, "findings": findings,
            "high_issues": high_sev,
            "medium_issues": med_sev,
            "low_issues": metrics.get("SEVERITY.LOW", 0),
            "loc_scanned": metrics.get("loc", 0),
            "files_scanned": files_scanned,
            "files_skipped": len(errors),
        }
    except subprocess.TimeoutExpired:
        return {**scan, "status": "ERROR", "reason": "Bandit timed out."}
    except OSError:
        return {**scan, "status": "ERROR", "reason": "Bandit could not start."}
    except (AttributeError, KeyError, TypeError, ValueError):
        return {**scan, "status": "ERROR", "reason": "Bandit returned an invalid or incomplete report."}


def run_dependency_scan() -> Dict[str, Any]:
    """Check installed Python packages against the PyPI advisory feed."""
    scan = {"engine": "pip-audit", "scope": "Installed backend Python packages"}
    executable = _scanner_executable("pip-audit")
    if not executable:
        return {**scan, "status": "NOT RUN", "reason": "Scanner is not installed"}
    try:
        proc = subprocess.run(
            [
                executable, "--local", "--format", "json", "--vulnerability-service", "pypi",
                "--desc", "off", "--progress-spinner", "off", "--output", "stdout",
            ],
            capture_output=True, text=True, timeout=180,
        )
        data = json.loads(proc.stdout)
        dependencies = data.get("dependencies") if isinstance(data, dict) else None
        if proc.returncode not in (0, 1) or not isinstance(dependencies, list):
            raise ValueError("Invalid pip-audit report")
        skipped = 0
        vulnerabilities = []
        for dependency in dependencies:
            if not isinstance(dependency, dict) or not isinstance(dependency.get("name"), str):
                raise ValueError("Invalid dependency entry")
            if dependency.get("skip_reason"):
                skipped += 1
                continue
            if not isinstance(dependency.get("version"), str) or not isinstance(dependency.get("vulns"), list):
                raise ValueError("Incomplete dependency entry")
            for advisory in dependency["vulns"]:
                if not isinstance(advisory, dict) or not _rule_id(advisory.get("id")):
                    raise ValueError("Invalid advisory entry")
                fixes = advisory.get("fix_versions", [])
                if not isinstance(fixes, list) or any(not isinstance(version, str) for version in fixes):
                    raise ValueError("Invalid fixed versions")
                vulnerabilities.append({
                    "package": dependency["name"], "version": dependency["version"], "id": advisory["id"],
                    "fix_versions": fixes,
                })
        if bool(vulnerabilities) != (proc.returncode == 1):
            raise ValueError("pip-audit status and report disagree")
        scanned = len(dependencies) - skipped
        reason = "Some installed packages could not be checked against PyPI." if skipped else (
            "pip-audit did not report any installed packages." if not scanned else None
        )
        return {
            **scan, "status": "FAILED" if vulnerabilities else "INCOMPLETE" if reason else "PASSED",
            "packages_scanned": scanned, "skipped": skipped, "reason": reason,
            "vulnerabilities": vulnerabilities,
        }
    except subprocess.TimeoutExpired:
        return {**scan, "status": "ERROR", "reason": "The PyPI advisory check timed out."}
    except (OSError, TypeError, ValueError):
        return {**scan, "status": "ERROR", "reason": "pip-audit failed to return a usable PyPI advisory report."}


def _gitleaks_findings(report: Any) -> list[dict[str, Any]]:
    if report is None:  # Gitleaks can encode an empty findings slice as JSON null.
        return []
    if not isinstance(report, list):
        raise ValueError("Invalid Gitleaks report")
    return [
        _finding(
            rule=item["RuleID"], title="Potential secret exposure", severity="HIGH",
            path=item["File"], line=item["StartLine"], scope=BACKEND_SOURCE,
        )
        for item in report
    ]


def _trivy_findings(report: Any) -> list[dict[str, Any]]:
    if not isinstance(report, dict) or not isinstance(report.get("SchemaVersion"), int):
        raise ValueError("Invalid Trivy report")
    results = report.get("Results", [])
    if not isinstance(results, list):
        raise ValueError("Invalid Trivy results")
    return [
        _finding(
            rule=item.get("AVDID") or item["ID"], title=item.get("Title"), severity=item["Severity"],
            path=target["Target"], line=(item.get("CauseMetadata") or {}).get("StartLine"), scope=BACKEND_DIR,
        )
        for target in results for item in target.get("Misconfigurations", []) if item.get("Status") == "FAIL"
    ]


def run_optional_scan(
    executable: str, args: list[str], scope: str,
    parse_findings: Callable[[Any], list[dict[str, Any]]] | None = None,
) -> Dict[str, Any]:
    binary = _scanner_executable(executable)
    scan = {"engine": executable, "scope": scope}
    if not binary:
        return {**scan, "status": "NOT RUN", "reason": "Scanner is not installed"}
    try:
        proc = subprocess.run([binary, *args], capture_output=True, text=True, timeout=180)
        if proc.returncode not in (0, 10):
            return {**scan, "status": "ERROR", "reason": "Scanner failed"}
        status = "FAILED" if proc.returncode == 10 else "PASSED"
        if parse_findings is None:
            return {**scan, "status": status}
        findings = parse_findings(json.loads(proc.stdout))
        if bool(findings) != (proc.returncode == 10):
            raise ValueError("Scanner status and report disagree")
        return {**scan, "status": status, "findings": findings}
    except subprocess.TimeoutExpired:
        return {**scan, "status": "ERROR", "reason": "Scanner timed out"}
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        return {**scan, "status": "ERROR", "reason": "Scanner failed to return a usable report"}


def trigger_pipeline_scan(
    developer: str = "security-agent@sentinelx.ai",
    branch: str = "main",
    commit_sha: str | None = None,
    commit_msg: str | None = None,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
) -> Dict[str, Any]:
    """Run local pipeline checks and persist their evidence together."""
    checks = (
        ("sast", run_real_sast_scan),
        ("secrets", lambda: run_optional_scan(
            "gitleaks", [
                "dir", str(BACKEND_SOURCE), "--redact=100", "--exit-code", "10",
                "--report-format", "json", "--report-path", "-",
            ],
            "Backend source directory", _gitleaks_findings,
        )),
        ("dependencies", run_dependency_scan),
        ("container", lambda: run_optional_scan(
            "trivy", [
                "config", "--format", "json", "--severity", "HIGH,CRITICAL", "--exit-code", "10",
                "--skip-dirs", str(BACKEND_DIR / "venv"), str(BACKEND_DIR),
            ],
            "Backend container configuration (high and critical checks)", _trivy_findings,
        )),
    )
    details = {}
    statuses = {}
    for stage, scan in checks:
        if on_progress is not None:
            on_progress({"stage": stage, "completed": dict(statuses)})
        details[stage] = scan()
        statuses[stage] = details[stage].get("status", "ERROR")
    overall_status = (
        "FAILED" if "FAILED" in statuses.values()
        else "INCOMPLETE" if any(value not in ("PASSED", "WARNING") for value in statuses.values())
        else "PASSED WITH WARNINGS" if "WARNING" in statuses.values()
        else "PASSED"
    )

    display_dev = f"{developer} ({commit_msg[:24]}...)" if commit_msg else developer

    new_run = PipelineRun(
        id=f"RUN-{str(uuid.uuid4())[:8].upper()}",
        time=datetime.now(timezone.utc),
        commit_sha=commit_sha or "Not available",
        branch=branch,
        developer=display_dev,
        status=overall_status,
        sast_status=statuses["sast"],
        secret_status=statuses["secrets"],
        dependency_status=statuses["dependencies"],
        container_status=statuses["container"],
    )

    with Session(engine) as session:
        session.add(new_run)
        session.add(PipelineScanDetail(run_id=new_run.id, details_json=json.dumps(details)))
        session.commit()
        session.refresh(new_run)

    return {
        "run": new_run.model_dump(mode="json"),
        "sast_details": details["sast"],
        "secret_details": details["secrets"],
        "dependency_details": details["dependencies"],
        "container_details": details["container"],
    }

def simulate_pipeline_run():
    return trigger_pipeline_scan(developer="github-actions@ci", branch="main")["run"]

def seed_initial_runs():
    # Only real webhook pipeline executions will be recorded
    pass


# ==============================================================================
# DEVSECOPS AI SECURITY AUDIT TOOL (CREWAI) INTEGRATION
# ==============================================================================
import threading
from urllib.parse import urlparse

PIPELINE = [
    ("Network reconnaissance", "DNS, IP, ASN, SPF/DMARC, Shodan services", "target_reconnaissance_agent"),
    ("Web application inspection", "Headers, cookies, TLS, scraping", "web_application_security_inspector"),
    ("Endpoint discovery", "Sensitive paths, metadata, technology fingerprinting", "deep_endpoint_discovery_and_metadata_analyst"),
    ("DoS resilience testing", "Rate limits, methods, payloads, CDN/WAF", "dos_resilience_and_http_attack_tester"),
    ("Injection testing", "SQL injection, XSS, open redirects", "sql_injection_and_input_vulnerability_tester"),
    ("Authentication testing", "Login, sessions, enumeration, lockout", "authentication_and_session_security_tester"),
    ("CVE and OWASP analysis", "CVE research, CVSS, attack chains", "vulnerability_analyst"),
    ("Executive report", "Risk dashboard and remediation roadmap", "security_audit_report_generator"),
]

TOOL_CATALOG = [
    {"stage": 0, "title": "DNS / IP Recon", "detail": "Records, ASN, geolocation, SPF and DMARC"},
    {"stage": 0, "title": "Shodan InternetDB", "detail": "Ports, services, CPEs and known CVEs"},
    {"stage": 1, "title": "HTTP Headers", "detail": "Security header presence and severity"},
    {"stage": 1, "title": "Cookie Analyzer", "detail": "Secure, HttpOnly, SameSite and JWT checks"},
    {"stage": 1, "title": "SSL / TLS Inspector", "detail": "Certificate health and expiry"},
    {"stage": 1, "title": "Website Scraper", "detail": "Technology, forms, links and disclosures"},
    {"stage": 2, "title": "Endpoint Discovery", "detail": "Sensitive paths and exposed files"},
    {"stage": 2, "title": "Metadata Extractor", "detail": "Technology fingerprints and secret patterns"},
    {"stage": 3, "title": "Rate Limit Tester", "detail": "HTTP attack and resilience behavior"},
    {"stage": 4, "title": "SQL Injection Tester", "detail": "SQLi, XSS and open redirect probes"},
    {"stage": 5, "title": "Authentication Tester", "detail": "Login, sessions and enumeration"},
    {"stage": 6, "title": "Exa CVE Research", "detail": "Technology vulnerability intelligence"},
    {"stage": 6, "title": "URL Reader", "detail": "Source context for analysis"},
]

def target_is_valid(target: str) -> bool:
    candidate = target.strip()
    parsed = urlparse(candidate if "://" in candidate else f"https://{candidate}")
    return bool(parsed.netloc and " " not in candidate)

def severity_counts(report: str) -> dict[str, int]:
    return {
        severity: len(re.findall(rf"\b{severity}\b", report, flags=re.IGNORECASE))
        for severity in ("Critical", "High", "Medium", "Low")
    }

def clean_report_markdown(report: str) -> str:
    cleaned = report.strip()
    cleaned = re.sub(r"^```(?:markdown|md|text)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    # Strip residual emoji glyphs
    cleaned = re.sub(r"[\U00010000-\U0010ffff]|[\u2600-\u27bf]|[\u2300-\u23ff]|[\ufe0f]|[\u200d]|[\u2b50]|[\u20e3]", "", cleaned)
    return cleaned.strip()

# Global Run State for DevSecOps AI Audit
audit_run_state: Dict[str, Any] = {
    "status": "idle",
    "completed": 0,
    "active": PIPELINE[0][0],
    "stage_index": 0,
    "mode": "guided",
    "scan_depth": "deep",
    "target": "",
    "provider": "gemini",
    "events": [],
    "report": "",
    "reports": {},
    "error": None,
    "stop_requested": False,
    "started": None,
    "lock": threading.Lock(),
}

def get_crew_class():
    crew_project_dir = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "devsecops_ai_security_audit_tool_v6_crewai-project"
    )
    src_dir = os.path.join(crew_project_dir, "src")
    import sys
    import importlib
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    
    # Load .env keys directly into os.environ
    dev_env = os.path.join(crew_project_dir, ".env")
    if os.path.exists(dev_env):
        try:
            with open(dev_env, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        os.environ.setdefault(k.strip(), v.strip())
        except Exception:
            pass

    crew_module = importlib.import_module("devsecops_ai_security_audit_tool.crew")
    return getattr(crew_module, "DevsecopsAiSecurityAuditToolCrew")

def audit_task_progress_callback(state: dict, task_output) -> None:
    description = getattr(task_output, "description", "") or ""
    text = description.lower()
    completed_index = 0
    for index, (title, _, agent_name) in enumerate(PIPELINE):
        if agent_name.replace("_", " ") in text or any(word in text for word in title.lower().split()[:2]):
            completed_index = index
            break
    with state["lock"]:
        state["completed"] = max(state["completed"], completed_index + 1)
        next_index = min(state["completed"], len(PIPELINE) - 1)
        state["active"] = PIPELINE[next_index][0]
        state["events"].append({
            "time": datetime.now().strftime("%H:%M:%S"),
            "label": PIPELINE[completed_index][0],
            "status": "complete"
        })

# ==============================================================================
# HIGH-PERFORMANCE LIVE AUDIT ENGINE & RUNNER
# ==============================================================================
import socket
import ssl
import time

def _llm_synthesize(prompt: str, system_prompt: str = "You are an elite DevSecOps security analyst. Generate clean, structured markdown.") -> str:
    # Load backend root .env if not already loaded
    env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), ".env")
    if os.path.exists(env_path):
        try:
            with open(env_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        os.environ.setdefault(k.strip(), v.strip())
        except Exception:
            pass

    from app.assistant.service import get_gemini_api_key
    api_key = get_gemini_api_key()
    
    if not api_key:
        return ""

    if api_key.startswith("gsk_") or api_key.startswith("xai-"):
        import httpx
        is_groq = api_key.startswith("gsk_")
        base_url = "https://api.groq.com/openai/v1/chat/completions" if is_groq else "https://api.x.ai/v1/chat/completions"
        models_to_try = (
            ["openai/gpt-oss-120b", "qwen/qwen3.8-27b", "openai/gpt-oss-20b", "allam-2-7b", "llama-3.3-70b-versatile"]
            if is_groq
            else ["grok-3", "grok-2-latest", "grok-beta"]
        )
        for model_name in models_to_try:
            try:
                res = httpx.post(
                    base_url,
                    headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                    json={
                        "model": model_name,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": prompt},
                        ],
                        "temperature": 0.2,
                        "max_tokens": 2048,
                    },
                    timeout=20.0,
                )
                if res.status_code == 200:
                    text = (res.json()["choices"][0]["message"].get("content") or "").strip()
                    if text:
                        return clean_report_markdown(text)
            except Exception:
                continue
        return ""

    candidate_models = ["gemini-2.5-flash", "gemini-2.0-flash", "gemini-flash-latest"]
    is_vertex_key = api_key.startswith("AQ.")
    
    # Method 1: SDK
    for model_name in candidate_models:
        try:
            from google import genai
            client = genai.Client(vertexai=is_vertex_key, api_key=api_key)
            resp = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config={"system_instruction": system_prompt, "temperature": 0.2}
            )
            if resp and resp.text:
                return clean_report_markdown(resp.text)
        except Exception:
            continue

    # Method 2: Direct REST
    import httpx
    for model_name in candidate_models:
        try:
            payload = {
                "contents": [{"role": "user", "parts": [{"text": f"{system_prompt}\n\n{prompt}"}]}],
                "generationConfig": {"temperature": 0.2, "maxOutputTokens": 2048}
            }
            if is_vertex_key:
                url = f"https://aiplatform.googleapis.com/v1beta1/publishers/google/models/{model_name}:generateContent"
                res = httpx.post(url, headers={"x-goog-api-key": api_key}, json=payload, timeout=15.0)
            else:
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={api_key}"
                res = httpx.post(url, json=payload, timeout=15.0)
            if res.status_code == 200:
                candidates = res.json().get("candidates", [])
                if candidates:
                    text_part = candidates[0].get("content", {}).get("parts", [{}])[0].get("text", "")
                    if text_part:
                        return clean_report_markdown(text_part)
        except Exception:
            continue
    return ""

# ------------------------------------------------------------------------------
# Zero-dependency Custom Tool Loader (CrewAI Fallback)
# ------------------------------------------------------------------------------
import types
import importlib.util
from pydantic import BaseModel as PydanticBaseModel

if "crewai" not in sys.modules:
    try:
        if importlib.util.find_spec("crewai") is None:
            raise ImportError("crewai not found")
        importlib.import_module("crewai")
    except Exception:
        m_crewai = types.ModuleType("crewai")
        m_tools = types.ModuleType("crewai.tools")
        class MockBaseTool(PydanticBaseModel):
            pass
        m_tools.BaseTool = MockBaseTool
        m_crewai.tools = m_tools
        sys.modules["crewai"] = m_crewai
        sys.modules["crewai.tools"] = m_tools

# Direct imports from app.devsecops.crew_tools.tools
from app.devsecops.crew_tools.tools.dns_ip_recon_tool import DnsIpReconTool
from app.devsecops.crew_tools.tools.shodan_port_service_lookup import ShodanPortServiceLookupTool
from app.devsecops.crew_tools.tools.http_security_headers_inspector import HttpSecurityHeadersInspectorTool
from app.devsecops.crew_tools.tools.cookie_security_analyzer import CookieSecurityAnalyzerTool
from app.devsecops.crew_tools.tools.ssl_tls_certificate_inspector import SslTlsCertificateInspectorTool
from app.devsecops.crew_tools.tools.deep_endpoint_directory_discovery_tool import DeepEndpointDirectoryDiscoveryTool
from app.devsecops.crew_tools.tools.metadata_information_disclosure_extractor import MetadataInformationDisclosureExtractorTool
from app.devsecops.crew_tools.tools.rate_limiting_dos_resilience_tester import RateLimitingDoSResilienceTesterTool
from app.devsecops.crew_tools.tools.sql_injection_vulnerability_tester import SqlInjectionVulnerabilityTesterTool
from app.devsecops.crew_tools.tools.authentication_security_tester import AuthenticationSecurityTesterTool
from app.devsecops.crew_tools.tools.cve_owasp_intelligence_analyzer import CveOwaspIntelligenceAnalyzerTool
from app.devsecops.crew_tools.tools.executive_security_report_generator import ExecutiveSecurityReportGeneratorTool

def _save_audit_findings(run_id: str, findings: list[dict[str, str]]) -> None:
    """Store observations once per audit and create alerts for medium/high severity."""
    with Session(engine) as session:
        for item in findings:
            finding_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{run_id}|{item['target']}|{item['title']}"))
            if session.get(AuditFinding, finding_id) is not None:
                continue
            session.add(AuditFinding(id=finding_id, run_id=run_id, **item))
            if item["severity"] in {"CRITICAL", "HIGH", "MEDIUM"}:
                session.add(Alert(id=f"AUD-{finding_id}", title=item["title"], severity=item["severity"],
                                  source=item["target"], message=item["evidence"]))
        session.commit()

def _execute_native_stage(target: str, stage_index: int, prior_reports: list[str], run_id: str = "", scan_depth: str = "deep") -> str:
    """Executes a deep, comprehensive security scan for the selected pipeline stage using real live tools."""
    parsed = urlparse(target if "://" in target else f"https://{target}")
    host = parsed.netloc or parsed.path.split("/")[0]
    base_url = f"{parsed.scheme or 'https'}://{host}"
    login_url = f"{base_url}/login"
    depth = scan_depth if scan_depth in ("standard", "deep", "aggressive") else "deep"

    try:
        if stage_index == 0:
            # Stage 0: Network Reconnaissance (DNS, IP, ASN, Shodan)
            recon_output = ""
            try:
                recon_output = DnsIpReconTool()._run(target=host)
            except Exception as e:
                recon_output = f"⚠️ DNS Recon Warning: {str(e)}"

            shodan_output = ""
            try:
                shodan_output = ShodanPortServiceLookupTool()._run(host=host)
            except Exception as e:
                shodan_output = f"⚠️ Shodan Lookup Warning: {str(e)}"

            return f"""{clean_report_markdown(recon_output)}

---

{clean_report_markdown(shodan_output)}
"""

        elif stage_index == 1:
            # Stage 1: Web Application Inspection (Headers, Cookies, SSL)
            headers_output = ""
            try:
                headers_output, header_findings = HttpSecurityHeadersInspectorTool().inspect(url=base_url)
            except Exception as e:
                headers_output = f"⚠️ Header Analysis Warning: {str(e)}"
                header_findings = []
            if run_id and header_findings:
                _save_audit_findings(run_id, header_findings)

            cookie_output = ""
            try:
                cookie_output = CookieSecurityAnalyzerTool()._run(url=base_url)
            except Exception as e:
                cookie_output = f"⚠️ Cookie Analysis Warning: {str(e)}"

            ssl_output = ""
            try:
                if parsed.scheme == "https":
                    ssl_output, ssl_findings = SslTlsCertificateInspectorTool().inspect(domain=base_url)
                else:
                    ssl_output, ssl_findings = "## TLS inspection\n\nNot run: target uses HTTP.", []
            except Exception as e:
                ssl_output = f"⚠️ SSL Inspection Warning: {str(e)}"
                ssl_findings = []
            if run_id and ssl_findings:
                _save_audit_findings(run_id, ssl_findings)

            return f"""{clean_report_markdown(headers_output)}

{clean_report_markdown(cookie_output)}

{clean_report_markdown(ssl_output)}
"""

        elif stage_index == 2:
            # Stage 2: Endpoint Discovery & Metadata Extraction
            endpoint_output = ""
            endpoint_findings: list[dict[str, str]] = []
            try:
                endpoint_output, endpoint_findings = DeepEndpointDirectoryDiscoveryTool().inspect(base_url=base_url, depth=depth)
            except Exception as e:
                endpoint_output = f"⚠️ Endpoint Discovery Warning: {str(e)}"
            if run_id and endpoint_findings:
                _save_audit_findings(run_id, endpoint_findings)

            metadata_output = ""
            try:
                metadata_output = MetadataInformationDisclosureExtractorTool()._run(url=base_url)
            except Exception as e:
                metadata_output = f"⚠️ Metadata Extraction Warning: {str(e)}"

            return f"""{clean_report_markdown(endpoint_output)}

{clean_report_markdown(metadata_output)}
"""

        elif stage_index == 3:
            # Stage 3: DoS Resilience Testing
            dos_output = ""
            dos_findings: list[dict[str, str]] = []
            try:
                dos_output, dos_findings = RateLimitingDoSResilienceTesterTool().inspect(url=base_url, depth=depth)
            except Exception as e:
                dos_output = f"⚠️ DoS & Rate Limit Testing Warning: {str(e)}"
            if run_id and dos_findings:
                _save_audit_findings(run_id, dos_findings)

            return clean_report_markdown(dos_output)

        elif stage_index == 4:
            # Stage 4: Injection Testing
            sqli_output = ""
            try:
                sqli_output, injection_findings = SqlInjectionVulnerabilityTesterTool().inspect(url=base_url, depth=depth)
            except TypeError:
                sqli_output, injection_findings = SqlInjectionVulnerabilityTesterTool().inspect(url=base_url)
            except Exception as e:
                sqli_output = f"⚠️ Injection Testing Warning: {str(e)}"
                injection_findings = []
            if run_id and injection_findings:
                _save_audit_findings(run_id, injection_findings)

            return clean_report_markdown(sqli_output)

        elif stage_index == 5:
            # Stage 5: Authentication Testing
            auth_output = ""
            auth_findings: list[dict[str, str]] = []
            try:
                auth_output, auth_findings = AuthenticationSecurityTesterTool().inspect(url=login_url)
            except Exception:
                try:
                    auth_output, auth_findings = AuthenticationSecurityTesterTool().inspect(url=base_url)
                except Exception as e:
                    auth_output = f"⚠️ Authentication Security Testing Warning: {str(e)}"
            if run_id and auth_findings:
                _save_audit_findings(run_id, auth_findings)

            return clean_report_markdown(auth_output)

        elif stage_index == 6:
            # Stage 6: CVE and OWASP Analysis
            prior_context = "\n\n".join(prior_reports)
            
            cve_owasp_output = ""
            try:
                cve_owasp_output = CveOwaspIntelligenceAnalyzerTool()._run(target=target, prior_context=prior_context)
            except Exception as e:
                cve_owasp_output = f"⚠️ CVE & OWASP Analysis Warning: {str(e)}"

            return clean_report_markdown(cve_owasp_output)


        elif stage_index == 7:
            db_findings: list[AuditFinding] = []
            if run_id:
                try:
                    with Session(engine) as session:
                        db_findings = list(session.exec(select(AuditFinding).where(AuditFinding.run_id == run_id)).all())
                except Exception:
                    db_findings = []

            sev_tally = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for item in db_findings:
                sev_key = item.severity.upper()
                if sev_key in sev_tally:
                    sev_tally[sev_key] += 1

            penalty = sev_tally["CRITICAL"] * 25 + sev_tally["HIGH"] * 12 + sev_tally["MEDIUM"] * 5 + sev_tally["LOW"] * 2
            computed_score = max(10, 100 - penalty)
            grade = (
                "A" if computed_score >= 90 else
                "B" if computed_score >= 80 else
                "C" if computed_score >= 65 else
                "D" if computed_score >= 50 else "F"
            )

            sections = [
                "# Security Audit Evidence Summary",
                f"**Target:** `{target}` | **Scan Depth:** `{depth.upper()}` | **Posture Grade:** `{grade}` (`{computed_score}/100`)",
                "",
                "Review the stage evidence below. Scanner output can contain errors and requires manual validation; it does not establish compliance or confirm exploitation.",
                "",
                "## Verified Observation Tally",
                "",
                "| Severity | Verified Database Observations | Scoring Weight |",
                "|---|---|---|",
                f"| Critical | `{sev_tally['CRITICAL']}` | 25 pts / finding |",
                f"| High | `{sev_tally['HIGH']}` | 12 pts / finding |",
                f"| Medium | `{sev_tally['MEDIUM']}` | 5 pts / finding |",
                f"| Low | `{sev_tally['LOW']}` | 2 pts / finding |",
            ]
            for index, report in enumerate(prior_reports):
                sections.append(f"## {PIPELINE[index][0]}\n\n{report}")
            return "\n\n".join(sections)


    except Exception as general_err:
        raise RuntimeError(f"Stage {stage_index} failed: {general_err}") from general_err

    return f"## Stage {stage_index} Assessment Completed for `{target}`"

def _save_audit_report(state: dict) -> None:
    """Persist a snapshot containing every completed stage, including partial runs."""
    with state["lock"]:
        report_id = state["run_id"]
        target = state["target"]
        reports = dict(state["reports"])
    if not reports:
        return
    content = "\n\n---\n\n".join(
        f"# {title}\n\n{report}" for title, report in reports.items()
    )
    with Session(engine) as session:
        saved = session.get(AuditReport, report_id)
        if saved is None:
            saved = AuditReport(id=report_id, target=target)
        saved.content = content
        saved.completed_stages = len(reports)
        session.add(saved)
        session.commit()

def _execute_full_audit(state: dict, target: str, provider: str) -> None:
    os.environ["AI_PROVIDER"] = provider
    with state["lock"]:
        state["status"] = "running"
        state["completed"] = 0
        scan_depth = state.get("scan_depth", "deep")
    
    prior_reports = []
    for stage_index in range(len(PIPELINE)):
        with state["lock"]:
            if state["stop_requested"]:
                state["status"] = "stopped"
                state["active"] = "Assessment paused"
                return
            state["active"] = PIPELINE[stage_index][0]
            state["completed"] = stage_index
            state["events"].append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "label": f"Starting {PIPELINE[stage_index][0]}",
                "status": "running"
            })

        t_stage = time.time()
        try:
            stage_report = _execute_native_stage(target, stage_index, prior_reports, state["run_id"], scan_depth)
            elapsed_ms = int((time.time() - t_stage) * 1000)
            prior_reports.append(stage_report)
            with state["lock"]:
                state["report"] = stage_report
                state["reports"][PIPELINE[stage_index][0]] = stage_report
                state["completed"] = stage_index + 1
                state["events"].append({
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "label": f"{PIPELINE[stage_index][0]} ({elapsed_ms}ms)",
                    "status": "complete"
                })
            _save_audit_report(state)
        except Exception as e:
            with state["lock"]:
                state["status"] = "failed"
                state["error"] = f"Error during {PIPELINE[stage_index][0]}: {str(e)}"
            return

    with state["lock"]:
        state["status"] = "stopped" if state["stop_requested"] else "complete"
        state["active"] = "Assessment paused" if state["stop_requested"] else "Assessment complete"
        state["completed"] = len(PIPELINE)
        if prior_reports:
            state["report"] = prior_reports[-1]

def _execute_guided_stage(state: dict, stage_index: int) -> None:
    os.environ["AI_PROVIDER"] = state.get("provider", "gemini")
    with state["lock"]:
        state["status"] = "running"
        state["active"] = PIPELINE[stage_index][0]
        state["completed"] = stage_index
        scan_depth = state.get("scan_depth", "deep")
        state["events"].append({
            "time": datetime.now().strftime("%H:%M:%S"),
            "label": f"Starting {PIPELINE[stage_index][0]}",
            "status": "running"
        })
    
    prior_reports = list(state["reports"].values())
    target = state["target"]

    t_stage = time.time()
    try:
        report = _execute_native_stage(target, stage_index, prior_reports, state["run_id"], scan_depth)
        elapsed_ms = int((time.time() - t_stage) * 1000)
        with state["lock"]:
            state["report"] = report
            state["reports"][PIPELINE[stage_index][0]] = report
            state["completed"] = stage_index + 1
            state["active"] = PIPELINE[stage_index][0]
            state["events"].append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "label": f"{PIPELINE[stage_index][0]} ({elapsed_ms}ms)",
                "status": "complete"
            })
        _save_audit_report(state)
        with state["lock"]:
            state["status"] = ("stopped" if state["stop_requested"] else
                               "running" if state["mode"] == "all" else "complete")
    except Exception as e:
        with state["lock"]:
            state["status"] = "failed"
            state["error"] = f"Stage execution failed: {str(e)}"

def _execute_remaining_stages(state: dict) -> None:
    with state["lock"]:
        start_index = state["completed"]
        state["mode"] = "all"
        state["status"] = "running"
    for stage_index in range(start_index, len(PIPELINE)):
        with state["lock"]:
            if state["stop_requested"]:
                state["status"] = "stopped"
                state["active"] = "Assessment paused"
                return
        _execute_guided_stage(state, stage_index)
        with state["lock"]:
            if state["status"] in ("failed", "stopped"):
                return
    with state["lock"]:
        state["status"] = "complete"
        state["active"] = "Assessment complete"

def start_audit_run(target: str, mode: str = "guided", provider: str = "gemini", scan_depth: str = "deep") -> Dict[str, Any]:
    depth = scan_depth if scan_depth in ("standard", "deep", "aggressive") else "deep"
    with audit_run_state["lock"]:
        if audit_run_state["status"] in ("queued", "running"):
            raise ValueError("An audit stage is already running.")
        audit_run_state["status"] = "queued"
        audit_run_state["run_id"] = str(uuid.uuid4())
        audit_run_state["completed"] = 0
        audit_run_state["active"] = PIPELINE[0][0]
        audit_run_state["stage_index"] = 0
        audit_run_state["mode"] = mode
        audit_run_state["scan_depth"] = depth
        audit_run_state["target"] = target
        audit_run_state["provider"] = provider
        audit_run_state["events"] = []
        audit_run_state["report"] = ""
        audit_run_state["reports"] = {}
        audit_run_state["error"] = None
        audit_run_state["stop_requested"] = False
        audit_run_state["started"] = datetime.now().strftime("%Y-%m-%d %H:%M")

    if mode == "guided":
        threading.Thread(target=_execute_guided_stage, args=(audit_run_state, 0), daemon=True).start()
    else:
        threading.Thread(target=_execute_full_audit, args=(audit_run_state, target, provider), daemon=True).start()

    return get_audit_status()

def next_guided_stage() -> Dict[str, Any]:
    with audit_run_state["lock"]:
        next_idx = audit_run_state["completed"]
        if next_idx >= len(PIPELINE):
            raise ValueError("All audit stages have already completed.")
        if audit_run_state["status"] in ("idle", "queued", "running"):
            raise ValueError("Start an audit and wait for the current stage to finish.")
        audit_run_state["stage_index"] = next_idx
        audit_run_state["status"] = "queued"
        audit_run_state["mode"] = "guided"
        audit_run_state["error"] = None
        audit_run_state["stop_requested"] = False
    threading.Thread(target=_execute_guided_stage, args=(audit_run_state, next_idx), daemon=True).start()
    return get_audit_status()

def run_all_remaining() -> Dict[str, Any]:
    with audit_run_state["lock"]:
        if audit_run_state["status"] in ("idle", "queued", "running"):
            raise ValueError("Start an audit and wait for the current stage to finish.")
        if audit_run_state["completed"] >= len(PIPELINE):
            raise ValueError("All audit stages have already completed.")
        audit_run_state["stop_requested"] = False
        audit_run_state["status"] = "queued"
    threading.Thread(target=_execute_remaining_stages, args=(audit_run_state,), daemon=True).start()
    return get_audit_status()

def stop_audit() -> Dict[str, Any]:
    with audit_run_state["lock"]:
        audit_run_state["stop_requested"] = True
        if audit_run_state["status"] not in ("queued", "running"):
            audit_run_state["status"] = "stopped"
            audit_run_state["active"] = "Assessment paused"
        else:
            audit_run_state["active"] = "Stopping after the current stage"
    return get_audit_status()

def get_audit_status() -> Dict[str, Any]:
    with audit_run_state["lock"]:
        report_text = audit_run_state["report"]
        counts = severity_counts(report_text) if report_text else {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        
        return {
            "status": audit_run_state["status"],
            "completed": audit_run_state["completed"],
            "total_stages": len(PIPELINE),
            "active": audit_run_state["active"],
            "stage_index": audit_run_state["stage_index"],
            "mode": audit_run_state["mode"],
            "scan_depth": audit_run_state.get("scan_depth", "deep"),
            "target": audit_run_state["target"],
            "provider": audit_run_state["provider"],
            "events": list(audit_run_state["events"]),
            "report": report_text,
            "reports": dict(audit_run_state["reports"]),
            "counts": counts,
            "error": audit_run_state["error"],
            "started": audit_run_state["started"],
            "pipeline": [
                {"title": title, "detail": detail, "agent": agent}
                for title, detail, agent in PIPELINE
            ],
            "tools": TOOL_CATALOG,
        }

