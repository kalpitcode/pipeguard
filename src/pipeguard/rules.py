"""The four security checks. Each is a function: Workflow -> iterator of Findings."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from pipeguard import expressions
from pipeguard.workflow import Mapping, Text, Workflow, as_map, as_text

SEVERITIES = ("low", "medium", "high")


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    message: str
    fix: str


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    check: Callable[[Workflow], Iterator[Finding]]


# Events an outsider can trigger that still run with secrets and a possibly
# writable token. `pull_request` from a fork gets neither, so it is not here.
PRIVILEGED = {
    "pull_request_target", "workflow_run", "issues", "issue_comment",
    "discussion", "discussion_comment", "commit_comment", "gollum",
}  # fmt: skip

_PR = {
    "pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment",
}  # fmt: skip

# Attacker-controlled text -> the events that provide it.
UNTRUSTED: dict[str, set[str]] = {
    "github.head_ref": {"pull_request", "pull_request_target"},
    "github.event.issue.title": {"issues", "issue_comment"},
    "github.event.issue.body": {"issues", "issue_comment"},
    "github.event.pull_request.title": _PR,
    "github.event.pull_request.body": _PR,
    "github.event.pull_request.head.ref": _PR,
    "github.event.pull_request.head.label": _PR,
    "github.event.pull_request.head.repo.default_branch": _PR,
    "github.event.pull_request.head.repo.description": _PR,
    "github.event.pull_request.head.repo.homepage": _PR,
    "github.event.comment.body": {
        "issue_comment", "pull_request_review_comment", "commit_comment", "discussion_comment",
    },
    "github.event.review.body": {"pull_request_review"},
    "github.event.discussion.title": {"discussion", "discussion_comment"},
    "github.event.discussion.body": {"discussion", "discussion_comment"},
    "github.event.pages.*.page_name": {"gollum"},
    "github.event.commits.*.message": {"push"},
    "github.event.commits.*.author.name": {"push"},
    "github.event.commits.*.author.email": {"push"},
    "github.event.head_commit.message": {"push"},
    "github.event.head_commit.author.name": {"push"},
    "github.event.head_commit.author.email": {"push"},
    "github.event.workflow_run.head_branch": {"workflow_run"},
    "github.event.workflow_run.display_title": {"workflow_run"},
    "github.event.workflow_run.head_commit.message": {"workflow_run"},
    "github.event.workflow_run.head_commit.author.name": {"workflow_run"},
    "github.event.workflow_run.head_commit.author.email": {"workflow_run"},
    "github.event.workflow_run.head_repository.description": {"workflow_run"},
}  # fmt: skip


def _env(*scopes: Mapping) -> dict[str, str]:
    """Merge env blocks, outermost first, the way GitHub does."""
    merged: dict[str, str] = {}
    for scope in scopes:
        for name, value in as_map(scope.get("env")).items():
            merged[name.lower()] = as_text(value)
    return merged


def _action(step: Mapping) -> str:
    """The action a step uses, lower-cased and without its version."""
    return as_text(step.get("uses")).split("@")[0].strip().lower()


# --- PG001 ---------------------------------------------------------------------------


_INPUTS = ("inputs.*", "github.event.inputs.*")
_FIXED_INPUT_TYPES = {"boolean", "number", "choice", "environment"}


def _is_free_text_input(path: str, workflow: Workflow) -> bool:
    """Whether ``path`` reads a workflow input that can hold arbitrary text."""
    if not any(expressions.matches(path, pattern) for pattern in _INPUTS):
        return False
    name = path.rsplit(".", 1)[-1]
    events = as_map(workflow.root.get("on"))
    types = {
        str(as_text(as_map(definition).get("type"))) or "string"
        for event in ("workflow_dispatch", "workflow_call")
        for key, definition in as_map(as_map(events.get(event)).get("inputs")).items()
        if key.lower() == name
    }
    return not types or not types <= _FIXED_INPUT_TYPES


def _injection_severity(sources: set[str], triggers: set[str]) -> tuple[str, str]:
    if not sources:
        return "low", "Whoever starts or calls this workflow chooses this input."
    events = set().union(*(UNTRUSTED[source] for source in sources))
    active = events & triggers
    if active & PRIVILEGED:
        names = ", ".join(sorted(active & PRIVILEGED))
        return "high", f"Outsiders can trigger this through {names}, which can expose secrets."
    if active:
        return "medium", f"Reachable through {', '.join(sorted(active))}."
    if "workflow_call" in triggers:
        return "medium", "Reachable if a calling workflow runs on an event that sets this value."
    return "low", "The current triggers do not set this value, but adding one would expose it."


def check_script_injection(workflow: Workflow) -> Iterator[Finding]:
    for job in workflow.jobs.values():
        for step in workflow.steps(job):
            scripts = [("shell command", as_text(step.get("run")))]
            if _action(step) == "actions/github-script":
                scripts.append(("JavaScript", as_text(as_map(step.get("with")).get("script"))))
            env = _env(workflow.root, job, step)

            for language, script in scripts:
                for full, inner in dict.fromkeys(expressions.find(script)):
                    paths = expressions.resolve(inner, env)
                    sources = {
                        pattern
                        for pattern in UNTRUSTED
                        if any(expressions.matches(path, pattern) for path in paths)
                    }
                    if not sources and not any(_is_free_text_input(p, workflow) for p in paths):
                        continue
                    severity, reason = _injection_severity(sources, workflow.triggers)
                    yield Finding(
                        rule="PG001",
                        severity=severity,
                        path=workflow.path,
                        line=script.line_of(full),
                        message=(
                            f"Untrusted text is pasted into a {language}: "
                            f"{' '.join(full.split())}. {reason}"
                        ),
                        fix=(
                            "Put the value in an `env:` variable and read that variable from the "
                            'script (for example "$TITLE" in bash or process.env.TITLE in '
                            "JavaScript)."
                        ),
                    )


# --- PG002 ---------------------------------------------------------------------------


def _write_scopes(permissions: object) -> list[str]:
    return [scope for scope, level in as_map(permissions).items() if level == "write"]


def check_permissions(workflow: Workflow) -> Iterator[Finding]:
    def finding(severity: str, line: int, message: str, fix: str) -> Finding:
        return Finding("PG002", severity, workflow.path, line, message, fix)

    minimal = "List only the scopes that are needed, for example `permissions: {contents: read}`."

    for where, scope in [("workflow", workflow.root), *workflow.jobs.items()]:
        if as_text(scope.get("permissions")).strip() == "write-all":
            label = "The workflow" if scope is workflow.root else f"Job '{where}'"
            line = scope.key_line("permissions")
            message = f"{label} gives its token write access to everything."
            yield finding("high", line, message, minimal)

    if "permissions" not in workflow.root:
        missing = [name for name, job in workflow.jobs.items() if "permissions" not in job]
        if missing:
            yield finding(
                "medium",
                workflow.root.key_line("jobs"),
                f"No token permissions are set for: {', '.join(missing)}. They fall back to the "
                "repository default, which may allow writes.",
                f"Add a top-level `permissions:` block. {minimal}",
            )
        return

    inheriting = [name for name, job in workflow.jobs.items() if "permissions" not in job]
    scopes = _write_scopes(workflow.root["permissions"])
    if scopes and len(workflow.jobs) > 1 and inheriting:
        yield finding(
            "low",
            workflow.root.key_line("permissions"),
            f"Write access ({', '.join(scopes)}) is granted to the whole workflow, so these jobs "
            f"all inherit it: {', '.join(inheriting)}.",
            "Move write permissions to the specific job that needs them.",
        )


# --- PG003 ---------------------------------------------------------------------------

_COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", re.IGNORECASE)
_VERSION = re.compile(r"v?\d")
_FIRST_PARTY = {"actions", "github"}


def check_unpinned(workflow: Workflow) -> Iterator[Finding]:
    for job in workflow.jobs.values():
        for holder in (job, *workflow.steps(job)):
            uses = as_text(holder.get("uses"))
            target = uses.strip()
            if not target or target.startswith("./"):
                continue

            if target.startswith("docker://"):
                if "@sha256:" not in target:
                    yield Finding(
                        "PG003", "medium", workflow.path, uses.line,
                        f"Docker image '{target}' is not pinned to a digest, so its contents "
                        "can change.",
                        "Reference the image by digest: `docker://image@sha256:...`.",
                    )  # fmt: skip
                continue

            name, separator, ref = target.partition("@")
            if not separator or name.split("/")[0].lower() in _FIRST_PARTY:
                continue
            if _COMMIT.fullmatch(ref):
                continue
            is_version = _VERSION.match(ref) is not None
            yield Finding(
                rule="PG003",
                severity="medium" if is_version else "high",
                path=workflow.path,
                line=uses.line,
                message=(
                    f"Third-party code '{target}' is not pinned to a commit. "
                    + (
                        "Its owner, or someone who compromises them, can move the tag."
                        if is_version
                        else "The reference looks like a branch, so every new commit runs here."
                    )
                ),
                fix=f"Pin it to a full commit hash: `{name}@<40-character hash>  # {ref}`.",
            )


# --- PG004 ---------------------------------------------------------------------------

_PWN_TRIGGERS = {"pull_request_target", "workflow_run", "issue_comment"}

_PR_CODE = (
    "github.head_ref",
    "github.event.pull_request.head.sha",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.repo.full_name",
    "github.event.pull_request.merge_commit_sha",
    "github.event.workflow_run.head_sha",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.id",
    "github.event.workflow_run.head_repository.full_name",
)

_PULL_REF = re.compile(r"\brefs/pull/")
_SHELL_CHECKOUT = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+(?:fetch|pull)\b[^\n]*\bpull/")

# Commands that run, or are configured by, files in the checked-out code.
_RUNS_CODE = re.compile(
    r"""(?:^|[;&|(]|\b(?:sudo|then|do|exec|time)\s)\s*(?:\w+=\S*\s+)*
    (?: (?:npm|npx|yarn|pnpm|bun|deno|node|tsc|jest
         |python3?|pip3?|pytest|tox|nox|poetry|uv|pre-commit
         |make|cmake|ninja|go|cargo|mvn|gradle|msbuild|dotnet|swift
         |ruby|bundle|rake|composer|php)(?=\s|$)
      | docker\s+(?:build|buildx|compose)\b
      | (?:bash|sh|source)\s+[^-\s]
      | \.\.?/\S
    )""",
    re.VERBOSE | re.MULTILINE,
)


def _checks_out_pr(step: Mapping, env: dict[str, str]) -> tuple[Text, int] | None:
    """If the step fetches PR code, return the value that does it and where it ends."""
    if _action(step) == "actions/checkout":
        options = as_map(step.get("with"))
        for key in ("ref", "repository"):
            value = as_text(options.get(key))
            paths = set().union(
                *(expressions.resolve(inner, env) for _, inner in expressions.find(value))
            )
            if _PULL_REF.search(value) or any(
                expressions.matches(path, pattern) for path in paths for pattern in _PR_CODE
            ):
                return value, len(value)
        return None
    script = as_text(step.get("run"))
    match = _SHELL_CHECKOUT.search(script)
    return (script, match.end()) if match else None


def _executes(step: Mapping) -> bool:
    return as_text(step.get("uses")).strip().startswith("./") or bool(
        _RUNS_CODE.search(as_text(step.get("run")))
    )


def check_untrusted_checkout(workflow: Workflow) -> Iterator[Finding]:
    triggers = workflow.triggers & _PWN_TRIGGERS
    if not triggers:
        return
    for name, job in workflow.jobs.items():
        steps = workflow.steps(job)
        for index, step in enumerate(steps):
            found = _checks_out_pr(step, _env(workflow.root, job, step))
            if not found:
                continue
            value, end = found
            same_script = "run" in step and _RUNS_CODE.search(value[end:])
            executes = bool(same_script) or any(_executes(later) for later in steps[index + 1 :])

            message = (
                f"Job '{name}' checks out pull request code on {', '.join(sorted(triggers))}, "
                "which runs with this repository's privileges. "
            )
            message += (
                "A later command then runs that code, so a pull request could steal secrets."
                if executes
                else "No later command obviously runs it, but adding one would be dangerous."
            )
            if "if" in job or "if" in step:
                message += " An `if:` condition is present; check that it really blocks outsiders."

            match = _SHELL_CHECKOUT.search(value) if "run" in step else None
            yield Finding(
                rule="PG004",
                severity="high" if executes else "medium",
                path=workflow.path,
                line=value.line_of(match.group(0)) if match else value.line,
                message=message,
                fix=(
                    "Build and test pull requests with the `pull_request` trigger. Keep privileged "
                    "work in a separate workflow that never runs the pull request's code."
                ),
            )
            break  # One finding per job is enough.


RULES = (
    Rule("PG001", "script-injection",
         "Untrusted text is inserted into a script", check_script_injection),
    Rule("PG002", "excessive-permissions",
         "The workflow token has more access than it should", check_permissions),
    Rule("PG003", "unpinned-action",
         "Third-party code is not pinned to an immutable version", check_unpinned),
    Rule("PG004", "untrusted-checkout",
         "A privileged workflow checks out pull request code", check_untrusted_checkout),
)  # fmt: skip


def scan(workflow: Workflow) -> list[Finding]:
    """Run every rule, dropping findings suppressed by a comment on the same line."""
    lines = workflow.source.splitlines()

    def suppressed(finding: Finding) -> bool:
        text = lines[finding.line - 1] if finding.line <= len(lines) else ""
        match = re.search(r"#\s*pipeguard:\s*ignore\[([^\]]*)\]", text)
        return bool(match) and finding.rule in {part.strip() for part in match[1].split(",")}

    found = [finding for rule in RULES for finding in rule.check(workflow)]
    return sorted(
        (finding for finding in found if not suppressed(finding)),
        key=lambda finding: (finding.line, finding.rule),
    )
