"""Measure PipeGuard (and zizmor, if installed) against hand-made labels.

    python benchmark/score.py --init     create or extend labels.csv with blank rows
    python benchmark/score.py            score the tools and write results.md

Labels are per file and per rule: "does this workflow contain this problem?"
Fill in every label BEFORE looking at any scanner's output, or the scores mean nothing.
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from pipeguard import __version__
from pipeguard.rules import RULES, scan
from pipeguard.workflow import WorkflowError, load

HERE = Path(__file__).parent
FIELDS = ["file", "rule", "vulnerable", "notes"]
RULE_IDS = [rule.id for rule in RULES]

# The closest zizmor audits. The definitions differ, so read every disagreement.
ZIZMOR_AUDITS = {
    "template-injection": "PG001",
    "excessive-permissions": "PG002",
    "unpinned-uses": "PG003",
    "dangerous-triggers": "PG004",
}

Labels = dict[tuple[str, str], bool]
Predictions = set[tuple[str, str]]


def workflow_files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.glob("*") if p.suffix.lower() in (".yml", ".yaml"))


def read_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8-sig", newline="") as handle:  # Excel adds a BOM.
        return list(csv.DictReader(handle))


def init(folder: Path, labels: Path) -> int:
    rows = read_rows(labels)
    known = {(row["file"], row["rule"]) for row in rows}
    added = [
        {"file": path.name, "rule": rule, "vulnerable": "", "notes": ""}
        for path in workflow_files(folder)
        for rule in RULE_IDS
        if (path.name, rule) not in known
    ]
    with labels.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows + added)
    print(f"{labels}: {len(added)} new row(s). Write yes or no in the 'vulnerable' column.")
    return 0


def read_labels(path: Path, folder: Path) -> Labels:
    labels: Labels = {}
    problems = []
    for number, row in enumerate(read_rows(path), start=2):
        key = (row.get("file") or "", row.get("rule") or "")
        answer = (row.get("vulnerable") or "").strip().lower()
        if answer not in ("yes", "no"):
            problems.append(f"line {number}: 'vulnerable' must be yes or no, got {answer!r}")
        elif key[1] not in RULE_IDS:
            problems.append(f"line {number}: unknown rule {key[1]!r}")
        elif not (folder / key[0]).is_file():
            problems.append(f"line {number}: {key[0]!r} is not in {folder}")
        elif key in labels:
            problems.append(f"line {number}: duplicate of {key[0]} {key[1]}")
        labels[key] = answer == "yes"
    if not labels:
        problems.append(f"{path} is missing or empty; run with --init first")
    if problems:
        raise SystemExit("Cannot score:\n  " + "\n  ".join(problems[:20]))
    return labels


def run_pipeguard(path: Path) -> set[str]:
    try:
        return {finding.rule for finding in scan(load(path))}
    except WorkflowError as error:
        raise SystemExit(f"PipeGuard could not scan {path.name}: {error}") from error


def find_zizmor() -> str | None:
    return shutil.which("zizmor", path=str(Path(sys.executable).parent)) or shutil.which("zizmor")


def zizmor_version(executable: str) -> str:
    done = subprocess.run([executable, "--version"], capture_output=True, encoding="utf-8")  # noqa: S603
    return done.stdout.strip() or "zizmor (unknown version)"


def run_zizmor(executable: str, path: Path) -> set[str]:
    command = [executable, "--offline", "--no-config", "--no-progress", "--format=json", str(path)]
    done = subprocess.run(command, capture_output=True, encoding="utf-8")  # noqa: S603
    try:
        findings = json.loads(done.stdout)
    except json.JSONDecodeError as error:
        raise SystemExit(f"zizmor could not scan {path.name}:\n{done.stderr}") from error
    return {ZIZMOR_AUDITS[f["ident"]] for f in findings if f["ident"] in ZIZMOR_AUDITS}


def ratio(part: int, whole: int) -> str:
    return f"{part / whole:.0%} ({part}/{whole})" if whole else "n/a"


def table(tool: str, labels: Labels, predicted: Predictions) -> list[str]:
    lines = [
        f"## {tool}",
        "",
        "| Rule | Correct alarms | False alarms | Misses | Precision | Recall |",
        "|---|---|---|---|---|---|",
    ]
    for rule in [*RULE_IDS, "All"]:
        keys = [key for key in labels if rule in (key[1], "All")]
        hits = sum(labels[key] and key in predicted for key in keys)
        false = sum(not labels[key] and key in predicted for key in keys)
        missed = sum(labels[key] and key not in predicted for key in keys)
        lines.append(
            f"| {rule} | {hits} | {false} | {missed} "
            f"| {ratio(hits, hits + false)} | {ratio(hits, hits + missed)} |"
        )
    wrong = sorted(key for key, truth in labels.items() if truth != (key in predicted))
    lines += ["", "Disagreements with the labels:", ""]
    lines += [f"- {name} {rule}: {'miss' if labels[name, rule] else 'false alarm'}"
              for name, rule in wrong] or ["- none"]  # fmt: skip
    return [*lines, ""]


def score(folder: Path, labels_path: Path, output: Path) -> int:
    labels = read_labels(labels_path, folder)
    names = sorted({name for name, _ in labels})
    report = ["# Benchmark results", "", f"{len(names)} workflows, {len(labels)} labels.", ""]

    ours = {(name, rule) for name in names for rule in run_pipeguard(folder / name)}
    report += table(f"PipeGuard {__version__}", labels, ours)

    zizmor = find_zizmor()
    if zizmor:
        with ThreadPoolExecutor(max_workers=4) as pool:
            found = list(pool.map(lambda name: run_zizmor(zizmor, folder / name), names))
        theirs = {(name, rule) for name, rules in zip(names, found, strict=True) for rule in rules}
        report += table(zizmor_version(zizmor), labels, theirs)
        report += [
            "zizmor's audits define some problems more broadly than PipeGuard's rules, and these "
            "labels follow PipeGuard's definitions, so this is not a ranking of the two tools. "
            "zizmor ran in its default mode; its pedantic mode reports more.",
            "",
        ]
    else:
        report += ["zizmor is not installed, so it was not compared.", ""]

    text = "\n".join(report)
    output.write_text(text, encoding="utf-8")
    print(text)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Score scanners against hand-made labels.")
    parser.add_argument("--init", action="store_true", help="create or extend the labels file")
    parser.add_argument("--workflows", type=Path, default=HERE / "workflows")
    parser.add_argument("--labels", type=Path, default=HERE / "labels.csv")
    parser.add_argument("--output", type=Path, default=HERE / "results.md")
    args = parser.parse_args()
    if not workflow_files(args.workflows):
        raise SystemExit(f"Put some workflow files in {args.workflows} first.")
    if args.init:
        return init(args.workflows, args.labels)
    return score(args.workflows, args.labels, args.output)


if __name__ == "__main__":
    sys.exit(main())
