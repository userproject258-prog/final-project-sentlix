import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from sqlmodel import Session, SQLModel, create_engine

from app.devsecops import service
from app.devsecops.service import run_real_sast_scan, run_dependency_scan, run_optional_scan
from app.models.core import PipelineScanDetail


@pytest.fixture(autouse=True)
def scanner_discovery(monkeypatch):
    monkeypatch.setattr(service, "_scanner_executable", lambda name: name)


def test_bandit_findings_are_reported():
    filename = str(service.BACKEND_SOURCE / "main.py")
    output = {
        "metrics": {"_totals": {"SEVERITY.HIGH": 1, "loc": 20}, filename: {}},
        "errors": [],
        "results": [{
            "filename": filename, "test_id": "B105", "test_name": "hardcoded_password_string",
            "issue_severity": "HIGH", "issue_confidence": "MEDIUM", "line_number": 12,
            "code": "password = 'private-fixture-value'", "issue_text": "private-fixture-value",
        }],
    }
    result = SimpleNamespace(returncode=1, stdout=json.dumps(output), stderr="")
    with patch("app.devsecops.service.subprocess.run", return_value=result):
        scan = run_real_sast_scan()
    assert scan["status"] == "FAILED"
    assert scan["high_issues"] == 1
    assert scan["files_scanned"] == 1
    assert scan["findings"] == [{
        "rule_id": "B105", "title": "hardcoded password string", "severity": "HIGH",
        "confidence": "MEDIUM", "path": "app/main.py", "line": 12,
    }]
    assert "private-fixture-value" not in json.dumps(scan)


def test_bandit_partial_coverage_does_not_pass():
    report = {
        "metrics": {"_totals": {}, "main.py": {}}, "results": [],
        "errors": [{"filename": "skipped.py", "reason": "private-fixture-error"}],
    }
    result = SimpleNamespace(returncode=0, stdout=json.dumps(report), stderr="")
    with patch("app.devsecops.service.subprocess.run", return_value=result):
        scan = run_real_sast_scan()
    assert scan["status"] == "INCOMPLETE"
    assert scan["files_skipped"] == 1
    assert "private-fixture-error" not in json.dumps(scan)


def test_bandit_errors_do_not_pass():
    results = [
        SimpleNamespace(returncode=2, stdout="", stderr="scan failed"),
        SimpleNamespace(returncode=0, stdout="invalid JSON", stderr=""),
        SimpleNamespace(returncode=0, stdout="{}", stderr=""),
    ]
    for result in results:
        with patch("app.devsecops.service.subprocess.run", return_value=result):
            assert run_real_sast_scan()["status"] == "ERROR"
    with patch("app.devsecops.service.subprocess.run", side_effect=FileNotFoundError("bandit")):
        assert run_real_sast_scan()["status"] == "ERROR"


def test_dependency_scan_reports_advisories_and_does_not_treat_errors_as_clean():
    report = {"dependencies": [{"name": "example", "version": "1.0", "vulns": [{"id": "TEST-1", "fix_versions": ["1.1"]}]}]}
    with patch("app.devsecops.service.subprocess.run", return_value=SimpleNamespace(returncode=1, stdout=json.dumps(report))):
        result = run_dependency_scan()
        assert result["status"] == "FAILED"
        assert result["vulnerabilities"][0]["id"] == "TEST-1"
    with patch("app.devsecops.service.subprocess.run", return_value=SimpleNamespace(returncode=1, stdout="")):
        assert run_dependency_scan()["status"] == "ERROR"


def test_dependency_scan_reports_skipped_packages_without_vulnerability_lists():
    report = {"dependencies": [
        {"name": "external", "skip_reason": "private-fixture-error"},
        {"name": "example", "version": "1.0", "vulns": []},
    ]}
    result = SimpleNamespace(returncode=0, stdout=json.dumps(report))
    with patch("app.devsecops.service.subprocess.run", return_value=result):
        scan = run_dependency_scan()
    assert scan["status"] == "INCOMPLETE"
    assert scan["packages_scanned"] == 1
    assert scan["skipped"] == 1
    assert "private-fixture-error" not in json.dumps(scan)


def test_optional_scanners_distinguish_findings_from_errors():
    with patch("app.devsecops.service._scanner_executable", return_value=None):
        assert run_real_sast_scan()["status"] == "NOT RUN"
        assert run_dependency_scan()["status"] == "NOT RUN"
        assert run_optional_scan("trivy", [], "test")["status"] == "NOT RUN"
    with patch("app.devsecops.service.subprocess.run", return_value=SimpleNamespace(returncode=10)):
        assert run_optional_scan("trivy", [], "test")["status"] == "FAILED"
    with patch("app.devsecops.service.subprocess.run", return_value=SimpleNamespace(returncode=2)):
        assert run_optional_scan("trivy", [], "test")["status"] == "ERROR"


def test_pipeline_persists_report_evidence_and_updates_each_check(monkeypatch):
    engine = create_engine("sqlite://")
    SQLModel.metadata.create_all(engine)
    monkeypatch.setattr(service, "engine", engine)
    reports = {
        "bandit": (0, {"metrics": {"_totals": {}, "main.py": {}}, "errors": [], "results": []}),
        "pip-audit": (0, {"dependencies": [{"name": "example", "version": "1.0", "vulns": []}]}),
        "gitleaks": (10, [{
            "RuleID": "generic-api-key", "File": "main.py", "StartLine": 18,
            "Secret": "private-fixture-value", "Match": "private-fixture-value",
        }]),
        "trivy": (10, {"SchemaVersion": 2, "Results": [{
            "Target": "Dockerfile", "Misconfigurations": [{
                "ID": "DS-0002", "Title": "Default user is root", "Severity": "HIGH", "Status": "FAIL",
                "CauseMetadata": {"StartLine": 1, "Code": "private-fixture-value"},
            }],
        }]}),
    }

    def fake_run(args, **kwargs):
        if args[0] == "gitleaks":
            assert "--redact=100" in args
            assert args[args.index("--report-path") + 1] == "-"
        code, report = reports[args[0]]
        return SimpleNamespace(returncode=code, stdout=json.dumps(report), stderr="")

    monkeypatch.setattr(service.subprocess, "run", fake_run)
    progress = []
    result = service.trigger_pipeline_scan(on_progress=progress.append)
    assert result["run"]["commit_sha"] == "Not available"
    assert result["run"]["status"] == "FAILED"
    assert isinstance(result["run"]["time"], str)
    assert [item["stage"] for item in progress] == ["sast", "secrets", "dependencies", "container"]
    assert progress[0]["completed"] == {}
    assert progress[3]["completed"] == {"sast": "PASSED", "secrets": "FAILED", "dependencies": "PASSED"}
    with Session(engine) as session:
        row = session.get(PipelineScanDetail, result["run"]["id"])
        assert "private-fixture-value" not in row.details_json
        evidence = json.loads(row.details_json)
        assert evidence["secrets"]["findings"][0]["path"] == "app/main.py"
        assert evidence["container"]["findings"][0]["path"] == "Dockerfile"
    engine.dispose()
