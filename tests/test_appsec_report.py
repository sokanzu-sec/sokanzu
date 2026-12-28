"""scripts/appsec/report.py: the table and the policy gates of `just appsec`, and the category of a local upload."""

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("appsec_report", ROOT / "scripts/appsec/report.py")
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)

TOOLS = ["opengrep", "trivy-fs", "trivy-image"]


def sarif(results=(), rules=()):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "t", "rules": list(rules)}}, "results": results}]}


def vuln(severity, fixed, vuln_id="CVE-2026-0001"):
    return {
        "VulnerabilityID": vuln_id,
        "PkgName": "perl-base",
        "InstalledVersion": "5.40.1-6",
        "FixedVersion": fixed,
        "Severity": severity,
    }


@pytest.fixture
def out(tmp_path):
    """A scan that found nothing: every tool wrote an empty report."""
    (tmp_path / "sarif").mkdir()
    (tmp_path / "appsec").mkdir()
    for tool in TOOLS:
        (tmp_path / "sarif" / f"{tool}.sarif").write_text(json.dumps(sarif()))
    for tool in ("trivy-fs", "trivy-image"):
        (tmp_path / "appsec" / f"{tool}.json").write_text(json.dumps({"Results": []}))
    return tmp_path


def trivy_report(out, tool, **result):
    (out / "appsec" / f"{tool}.json").write_text(json.dumps({"Results": [{"Target": "image (debian 13.6)", **result}]}))


def test_results_are_counted_by_security_severity_or_else_by_level():
    rules = [
        {"id": "CVE-1", "properties": {"security-severity": "9.8"}},
        {"id": "CVE-2", "properties": {"security-severity": "7.0"}},
        {"id": "CVE-3", "properties": {"security-severity": "5.5"}},
        {"id": "CVE-4", "properties": {"security-severity": "2.0"}},
        {"id": "sleep", "defaultConfiguration": {"level": "error"}},
        {"id": "plain"},
    ]
    results = [
        {"ruleId": "CVE-1", "level": "error"},
        {"ruleId": "CVE-2"},
        {"ruleId": "CVE-3"},
        {"ruleId": "CVE-4"},
        {"ruleId": "sleep"},
        {"ruleId": "plain"},
        {"ruleId": "plain", "level": "note"},
        {"ruleId": "plain", "level": "none"},
        {"ruleId": "plain", "level": "error", "suppressions": [{"kind": "inSource"}]},
    ]
    assert report.count(sarif(results, rules)) == {
        "results": 8,
        "critical": 1,
        "high": 1,
        "medium": 1,
        "low": 1,
        "error": 1,
        "warning": 1,
        "note": 2,
    }


def test_a_scan_with_nothing_to_enforce_passes(out, capsys):
    trivy_report(out, "trivy-image", Vulnerabilities=[vuln("HIGH", "1.2"), vuln("CRITICAL", "")])
    assert report.gate(TOOLS, [], out) == 0
    assert "passed the policy gates" in capsys.readouterr().out


@pytest.mark.parametrize("tool", ["trivy-fs", "trivy-image"])
def test_a_critical_vulnerability_with_a_fix_fails_the_gate(out, capsys, tool):
    trivy_report(out, tool, Vulnerabilities=[vuln("CRITICAL", "5.40.1-6+deb13u1", "CVE-2026-13221")])
    assert report.gate(TOOLS, [], out) == 1
    printed = capsys.readouterr().out
    assert "FAILED a policy gate" in printed
    assert f"{tool}: CRITICAL CVE-2026-13221 in perl-base 5.40.1-6, fixed in 5.40.1-6+deb13u1" in printed


def test_a_secret_in_the_image_fails_the_gate(out, capsys):
    trivy_report(out, "trivy-image", Secrets=[{"RuleID": "aws-access-key-id", "StartLine": 3}])
    assert report.gate(TOOLS, [], out) == 1
    assert "trivy-image: secret aws-access-key-id at image (debian 13.6):3" in capsys.readouterr().out


def test_a_scanner_that_did_not_report_is_not_a_pass(out, capsys):
    (out / "sarif" / "opengrep.sarif").unlink()
    assert report.gate(TOOLS, [], out) == 2
    assert report.gate(TOOLS, ["trivy-fs"], out) == 2
    printed = capsys.readouterr().out
    assert "INCOMPLETE" in printed
    assert "trivy-fs: the scanner failed" in printed


def test_a_report_only_scan_never_fails_the_gate(out, capsys):
    tools = [*TOOLS, "trivy-neo4j"]
    # Whatever it found, also what the gates forbid in the other Trivy scans.
    (out / "sarif" / "trivy-neo4j.sarif").write_text(json.dumps(sarif([{"ruleId": "CVE-1", "level": "error"}])))
    trivy_report(out, "trivy-neo4j", Vulnerabilities=[vuln("CRITICAL", "1.2")], Secrets=[{"RuleID": "key"}])
    assert report.gate(tools, [], out, ["trivy-neo4j"]) == 0
    assert "trivy-neo4j        1" in capsys.readouterr().out
    # And when it did not run at all.
    (out / "sarif" / "trivy-neo4j.sarif").unlink()
    assert report.gate(tools, [], out, ["trivy-neo4j"]) == 0
    assert report.gate(tools, ["trivy-neo4j"], out, ["trivy-neo4j"]) == 0
    printed = capsys.readouterr().out
    assert "passed the policy gates" in printed
    assert "trivy-neo4j: the scanner failed and wrote no report; it is report-only" in printed
    # The same scan, enforced, fails; and a report-only scan excuses no other.
    assert report.gate(tools, ["trivy-neo4j"], out) == 2
    assert report.gate(tools, ["opengrep"], out, ["trivy-neo4j"]) == 2


def test_github_gets_the_table_as_a_step_summary(out, tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    report.gate(TOOLS, [], out)
    assert "| opengrep | 0 |" in summary.read_text()


def test_a_local_upload_gets_the_category_of_the_workflow():
    tagged = report.categorise({"runs": [{"results": []}, {"automationDetails": {"id": "theirs/"}}]}, "zizmor")
    assert [run["automationDetails"]["id"] for run in tagged["runs"]] == ["zizmor/", "theirs/"]


def test_the_command_line(out, monkeypatch, capsys):
    monkeypatch.setattr(report, "OUT", out)
    assert report.main(["gate", *TOOLS, "--failed"]) == 0
    assert report.main(["gate", *TOOLS, "--failed", "opengrep"]) == 2
    assert report.main(["gate", *TOOLS, "--report-only", "opengrep", "--failed", "opengrep"]) == 0
    assert report.main(["gate", *TOOLS, "--report-only", "opengrep", "--failed", "trivy-fs"]) == 2
    assert report.main(["gate", "--report-only", "opengrep"]) == 64
    capsys.readouterr()
    assert report.main(["categorise", str(out / "sarif" / "opengrep.sarif"), "opengrep"]) == 0
    assert json.loads(capsys.readouterr().out)["runs"][0]["automationDetails"] == {"id": "opengrep/"}
    assert report.main([]) == 64
    assert report.main(["gate", "--failed"]) == 64
