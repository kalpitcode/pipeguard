"""Turn findings into text, JSON or SARIF."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from urllib.parse import quote

from pipeguard import __version__
from pipeguard.rules import RULES, SEVERITIES, Finding


@dataclass
class Result:
    scanned: int = 0
    skipped: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)


def _printable(text: str) -> str:
    """Escape control characters so a hostile workflow cannot send codes to the terminal."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def to_text(result: Result) -> str:
    lines: list[str] = []
    for finding in result.findings:
        location = f"{finding.path}:{finding.line}"
        lines += [
            _printable(f"{location}  {finding.severity.upper()}  {finding.rule}"),
            _printable(f"  {finding.message}"),
            _printable(f"  Fix: {finding.fix}"),
            "",
        ]
    lines += [_printable(f"ERROR  {path}: {reason}") for path, reason in result.errors]

    counts = Counter(finding.severity for finding in result.findings)
    summary = ", ".join(f"{counts[severity]} {severity}" for severity in reversed(SEVERITIES))
    lines.append(f"{result.scanned} workflow(s) scanned: {summary}")
    if result.skipped:
        lines.append(f"{result.skipped} YAML file(s) skipped because they are not workflows")
    return "\n".join(lines)


def to_json(result: Result) -> str:
    return json.dumps(
        {
            "version": __version__,
            "scanned": result.scanned,
            "skipped": result.skipped,
            "findings": [asdict(finding) for finding in result.findings],
            "errors": [{"path": path, "message": reason} for path, reason in result.errors],
        },
        indent=2,
    )


def to_sarif(result: Result) -> str:
    """SARIF 2.1.0, the format GitHub code scanning accepts."""
    levels = {"high": "error", "medium": "warning", "low": "note"}
    driver = {
        "name": "PipeGuard",
        "version": __version__,
        "rules": [
            {"id": rule.id, "name": rule.name, "shortDescription": {"text": rule.description}}
            for rule in RULES
        ],
    }
    results = [
        {
            "ruleId": finding.rule,
            "level": levels[finding.severity],
            "message": {"text": f"{finding.message} Fix: {finding.fix}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": quote(finding.path, safe="/:")},
                        "region": {"startLine": finding.line},
                    }
                }
            ],
        }
        for finding in result.findings
    ]
    notifications = [
        {"level": "error", "message": {"text": f"{path}: {reason}"}}
        for path, reason in result.errors
    ]
    run = {
        "tool": {"driver": driver},
        "results": results,
        "invocations": [
            {
                "executionSuccessful": not result.errors,
                "toolExecutionNotifications": notifications,
            }
        ],
    }
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [run],
        },
        indent=2,
    )


FORMATS = {"text": to_text, "json": to_json, "sarif": to_sarif}
