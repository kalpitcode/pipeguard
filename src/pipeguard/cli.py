"""Command-line interface.

Exit codes: 0 = clean, 1 = findings at or above --fail-on, 2 = something could not be scanned.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from pipeguard import __version__
from pipeguard.report import FORMATS, Result
from pipeguard.rules import SEVERITIES, scan
from pipeguard.workflow import NotAWorkflow, WorkflowError, load


def _yaml_files(folder: Path, recursive: bool) -> list[Path]:
    entries = folder.rglob("*") if recursive else folder.glob("*")
    return sorted(p for p in entries if p.suffix.lower() in (".yml", ".yaml") and p.is_file())


def discover(target: Path) -> list[tuple[Path, bool]]:
    """Files to scan, each with whether it is required to be a workflow."""
    if target.is_file():
        return [(target, True)]
    workflows = target / ".github" / "workflows"
    if workflows.is_dir():
        return [(path, True) for path in _yaml_files(workflows, recursive=False)]
    return [(path, False) for path in _yaml_files(target, recursive=True)]


def _display(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd()).as_posix()
    except ValueError:
        return path.as_posix()


def run(targets: Sequence[Path]) -> Result:
    result = Result()
    seen: set[Path] = set()
    for target in targets:
        if not target.exists():
            result.errors.append((str(target), "path does not exist"))
            continue
        for path, required in discover(target):
            if path.resolve() in seen:
                continue
            seen.add(path.resolve())
            name = _display(path)
            try:
                workflow = load(path, name)
            except NotAWorkflow as error:
                if required:
                    result.errors.append((name, str(error)))
                else:
                    result.skipped += 1
            except WorkflowError as error:
                result.errors.append((name, str(error)))
            else:
                result.scanned += 1
                result.findings += scan(workflow)
    if not result.scanned and not result.errors:
        result.errors.append((", ".join(map(str, targets)), "no workflow files found"))
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pipeguard", description="Find security problems in GitHub Actions workflows."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        default=[Path(".")],
        help="repositories, folders or workflow files (default: current folder)",
    )
    parser.add_argument("--format", choices=FORMATS, default="text", help="output format")
    parser.add_argument("--output", type=Path, metavar="FILE", help="write the report to a file")
    parser.add_argument(
        "--fail-on",
        choices=(*SEVERITIES, "never"),
        default="low",
        help="lowest severity that makes the exit code 1 (default: low)",
    )
    parser.add_argument("--version", action="version", version=f"pipeguard {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    result = run(args.paths)
    report = FORMATS[args.format](result)

    if args.output:
        try:
            args.output.write_text(report + "\n", encoding="utf-8")
        except OSError as error:
            print(f"pipeguard: cannot write report: {error}", file=sys.stderr)
            return 2
    else:
        # Some Windows consoles cannot show every character; replace instead of crashing.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="replace")
        print(report)

    if result.errors:
        return 2
    if args.fail_on == "never":
        return 0
    threshold = SEVERITIES.index(args.fail_on)
    return int(any(SEVERITIES.index(f.severity) >= threshold for f in result.findings))
