"""Load workflow YAML while remembering where every value came from.

We read YAML *nodes* instead of calling ``yaml.safe_load`` for two reasons:

* findings need line numbers, which plain dicts lose;
* YAML 1.1 turns the key ``on`` into the boolean ``True``. Keeping every scalar
  as text avoids that.

No Python objects are ever constructed from the file, so scanning is safe on
untrusted input.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

# Real workflows are far smaller. The limit stops a huge file from tying up a scan.
MAX_BYTES = 1_000_000


class WorkflowError(Exception):
    """The file could not be read or parsed."""


class NotAWorkflow(WorkflowError):
    """The file is valid YAML but is not a GitHub Actions workflow."""


class Text(str):
    """A string that knows its position in the source file."""

    line: int
    raw: str

    @classmethod
    def make(cls, value: str, line: int, raw: str) -> Text:
        text = cls(value)
        text.line = line
        text.raw = raw
        return text

    def line_of(self, needle: str) -> int:
        """Line of ``needle`` inside this value, or the value's first line."""
        index = self.raw.find(needle)
        return self.line if index < 0 else self.line + self.raw.count("\n", 0, index)


class Mapping(dict):
    line: int = 1

    def __init__(self) -> None:
        super().__init__()
        self.key_lines: dict[str, int] = {}

    def key_line(self, key: str) -> int:
        return self.key_lines.get(key, self.line)


class Sequence(list):
    line: int = 1


def as_map(value: object) -> Mapping:
    return value if isinstance(value, Mapping) else Mapping()


def as_list(value: object) -> list:
    return value if isinstance(value, Sequence) else []


def as_text(value: object) -> Text:
    return value if isinstance(value, Text) else Text.make("", 1, "")


@dataclass
class Workflow:
    path: str
    source: str
    root: Mapping

    @property
    def triggers(self) -> set[str]:
        on = self.root.get("on")
        if isinstance(on, Text):
            return {str(on)}
        if isinstance(on, Mapping):
            return set(on)
        return {str(item) for item in as_list(on) if isinstance(item, Text)}

    @property
    def jobs(self) -> dict[str, Mapping]:
        jobs = as_map(self.root.get("jobs"))
        return {name: job for name, job in jobs.items() if isinstance(job, Mapping)}

    @staticmethod
    def steps(job: Mapping) -> list[Mapping]:
        """The job's steps in order, including those inside ``parallel:`` groups."""
        found: list[Mapping] = []
        for step in as_list(job.get("steps")):
            if not isinstance(step, Mapping):
                continue
            if "parallel" in step:
                group = as_list(step["parallel"])
                found += [inner for inner in group if isinstance(inner, Mapping)]
            else:
                found.append(step)
        return found


def _convert(node: yaml.Node, source: str, done: dict[int, object], active: set[int]) -> object:
    key = id(node)
    if key in done:
        return done[key]  # A YAML alias: reuse the converted value.
    if key in active:
        raise WorkflowError("recursive YAML alias")
    active.add(key)

    line = node.start_mark.line + 1
    result: object
    if isinstance(node, yaml.MappingNode):
        mapping = Mapping()
        mapping.line = line
        for key_node, value_node in node.value:
            if isinstance(key_node, yaml.ScalarNode):
                mapping[key_node.value] = _convert(value_node, source, done, active)
                mapping.key_lines[key_node.value] = key_node.start_mark.line + 1
        result = mapping
    elif isinstance(node, yaml.SequenceNode):
        sequence = Sequence(_convert(item, source, done, active) for item in node.value)
        sequence.line = line
        result = sequence
    else:
        raw = source[node.start_mark.index : node.end_mark.index]
        result = Text.make(node.value, line, raw)

    active.discard(key)
    done[key] = result
    return result


def parse(source: str, path: str = "<string>") -> Workflow:
    try:
        node = yaml.compose(source, Loader=yaml.SafeLoader)
        root = _convert(node, source, {}, set()) if node is not None else None
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        reason = getattr(error, "problem", None) or "invalid content"
        raise WorkflowError(f"invalid YAML{where}: {reason}") from error
    except RecursionError as error:
        raise WorkflowError("YAML is nested too deeply") from error

    if not isinstance(root, Mapping) or "on" not in root or "jobs" not in root:
        raise NotAWorkflow("not a GitHub Actions workflow (needs 'on' and 'jobs')")
    return Workflow(path=path, source=source, root=root)


def load(path: Path, display_path: str | None = None) -> Workflow:
    try:
        if path.stat().st_size > MAX_BYTES:
            raise WorkflowError(f"file is too large (limit {MAX_BYTES:,} bytes)")
        source = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        raise WorkflowError(f"cannot read file: {error}") from error
    return parse(source, display_path or path.as_posix())
