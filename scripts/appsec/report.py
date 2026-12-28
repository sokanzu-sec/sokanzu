"""The summary and the policy gates of `just appsec`, and the category of a local upload.

report.py gate TOOL... [--report-only TOOL...] [--failed TOOL...]
    Count the results of out/sarif/<TOOL>.sarif, print the table and exit
      1 when a gate fails: Trivy reports a CRITICAL vulnerability that has a fix, or a secret in the image;
      2 when a scanner did not write its report.
    Every other result is reported, not enforced. A --report-only tool is counted and never fails the run,
    whatever it found and even when it wrote no report. docs/runbooks/appsec-scans.md explains the gates.

report.py categorise FILE TOOL
    Print FILE with runs[].automationDetails.id set to "<TOOL>/", the category the workflow's upload gives it,
    so that a local upload replaces that analysis in code scanning and does not start a second one.
"""

import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

OUT = Path("out")
SEVERITIES = ("critical", "high", "medium", "low")
LEVELS = ("error", "warning", "note")
COLUMNS = ("results", *SEVERITIES, *LEVELS)


def bucket(result: dict, rules: dict) -> str:
    """The column code scanning files a result under: its security severity when the rule has one, else its level."""
    rule = rules.get(result.get("ruleId"), {})
    score = (result.get("properties") or {}).get("security-severity") or (rule.get("properties") or {}).get(
        "security-severity"
    )
    if score is not None:
        score = float(score)
        return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
    return level if level in ("error", "warning") else "note"


def count(sarif: dict) -> dict:
    counts = dict.fromkeys(COLUMNS, 0)
    for run in sarif.get("runs") or []:
        tool = run.get("tool") or {}
        components = [tool.get("driver") or {}, *(tool.get("extensions") or [])]
        rules = {rule.get("id"): rule for component in components for rule in component.get("rules") or []}
        for result in run.get("results") or []:
            if result.get("suppressions"):
                continue
            counts["results"] += 1
            counts[bucket(result, rules)] += 1
    return counts


def trivy_violations(report: dict, tool: str) -> list[str]:
    """What the gates forbid in one Trivy JSON report."""
    violations = []
    for result in report.get("Results") or []:
        target = result.get("Target", "?")
        for vuln in result.get("Vulnerabilities") or []:
            if vuln.get("Severity") == "CRITICAL" and vuln.get("FixedVersion"):
                violations.append(
                    f"{tool}: CRITICAL {vuln.get('VulnerabilityID')} in {vuln.get('PkgName')} "
                    f"{vuln.get('InstalledVersion')}, fixed in {vuln['FixedVersion']} ({target})"
                )
        for secret in result.get("Secrets") or []:
            violations.append(f"{tool}: secret {secret.get('RuleID')} at {target}:{secret.get('StartLine')}")
    return violations


def table(rows: dict) -> str:
    width = max(len(tool) for tool in rows)
    lines = [" ".join([f"{'tool':<{width}}", *(f"{column:>8}" for column in COLUMNS)])]
    for tool, counts in rows.items():
        cells = [f"{counts[column]:>8}" if counts else f"{'-':>8}" for column in COLUMNS]
        lines.append(" ".join([f"{tool:<{width}}", *cells]))
    return "\n".join(lines)


def markdown(rows: dict, problems: list[str], verdict: str) -> str:
    lines = ["### AppSec scans", "", "| tool | " + " | ".join(COLUMNS) + " |", "|---|" + "---:|" * len(COLUMNS)]
    for tool, counts in rows.items():
        lines.append(f"| {tool} | " + " | ".join(str(counts[c]) if counts else "-" for c in COLUMNS) + " |")
    return "\n".join([*lines, "", f"**{verdict}**", *(f"- {problem}" for problem in problems), ""])


def gate(tools: list[str], failed: list[str], out: Path, report_only: Sequence[str] = ()) -> int:
    rows, missing, violations, notes = {}, [], [], []
    for tool in tools:
        path = out / "sarif" / f"{tool}.sarif"
        if tool in failed or not path.is_file():
            rows[tool] = None
            if tool in report_only:
                notes.append(f"{tool}: the scanner failed and wrote no report; it is report-only and fails nothing")
            else:
                missing.append(f"{tool}: the scanner failed and wrote no report (see its output above)")
            continue
        rows[tool] = count(json.loads(path.read_text(encoding="utf-8")))
        trivy_report = out / "appsec" / f"{tool}.json"
        if tool.startswith("trivy-") and tool not in report_only and trivy_report.is_file():
            violations += trivy_violations(json.loads(trivy_report.read_text(encoding="utf-8")), tool)

    if missing:
        code, verdict = 2, "appsec: INCOMPLETE, a scanner did not run"
    elif violations:
        code, verdict = 1, "appsec: FAILED a policy gate (docs/runbooks/appsec-scans.md)"
    else:
        code, verdict = 0, "appsec: passed the policy gates; the results above are reported, not enforced"
    problems = missing + violations + notes

    print()
    print(table(rows))
    print()
    print(verdict)
    for problem in problems:
        print(f"  {problem}")
    print(f"Reports: {out / 'sarif'}/<tool>.sarif")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as file:
            file.write(markdown(rows, problems, verdict))
    return code


def categorise(sarif: dict, tool: str) -> dict:
    for run in sarif.get("runs") or []:
        run.setdefault("automationDetails", {}).setdefault("id", f"{tool}/")
    return sarif


def main(argv: list[str]) -> int:
    match argv:
        case ["gate", *rest]:
            lists = {"tools": [], "--report-only": [], "--failed": []}
            current = lists["tools"]
            for arg in rest:
                if arg in lists:
                    current = lists[arg]
                else:
                    current.append(arg)
            if lists["tools"]:
                return gate(lists["tools"], lists["--failed"], OUT, lists["--report-only"])
        case ["categorise", file, tool]:
            json.dump(categorise(json.loads(Path(file).read_text(encoding="utf-8")), tool), sys.stdout)
            return 0
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
