"""Work out which context values can reach the output of a ``${{ }}`` expression.

Searching for text such as ``github.head_ref`` is not enough:

    ${{ github.head_ref || github.ref_name }}   outputs the branch name (unsafe)
    ${{ github.head_ref == 'main' }}            outputs only true/false (safe)

So this module parses the expression and returns only the values that *flow* to
the result. Paths are lower-cased and normalised, so ``github.event['issue'].title``
becomes ``github.event.issue.title`` and ``commits[0]`` becomes ``commits.*``.
A path passed through ``toJSON`` gets a ``.**`` suffix: everything below it leaks.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

# Quoted strings are matched as units so that '}}' inside one does not end the expression.
EXPRESSION = re.compile(r"\$\{\{((?:'[^']*'|[^'])*?)\}\}")

_TOKEN = re.compile(
    r"""\s*(?:
        (?P<string>'(?:[^']|'')*')
      | (?P<number>[+-]?(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?))
      | (?P<name>[A-Za-z_][A-Za-z0-9_-]*)
      | (?P<op>&&|\|\||==|!=|<=|>=|[!<>()\[\],.*])
    )""",
    re.VERBOSE,
)
_FALLBACK_PATH = re.compile(r"\b(?:github|env)(?:\.[\w*-]+)+", re.IGNORECASE)

# These return a boolean or a hash, never the text they were given.
_SAFE_FUNCTIONS = {
    "contains", "startswith", "endswith", "hashfiles",
    "success", "failure", "always", "cancelled",
}  # fmt: skip
_COMPARISONS = {"==", "!=", "<", ">", "<=", ">="}
_CONSTANTS = {"true", "false", "null", "nan", "infinity"}


class ExpressionError(ValueError):
    pass


@dataclass(frozen=True)
class _Value:
    path: str | None = None  # Set while the value is a plain context path.
    inner: frozenset[str] = frozenset()

    @property
    def flows(self) -> frozenset[str]:
        return frozenset({self.path}) if self.path else self.inner


_NOTHING = _Value()


def _tokenise(text: str) -> list[tuple[str, str]]:
    tokens, position, text = [], 0, text.rstrip()
    while position < len(text):
        match = _TOKEN.match(text, position)
        if not match:
            raise ExpressionError(f"unexpected character at offset {position}")
        tokens.append((str(match.lastgroup), match.group(str(match.lastgroup))))
        position = match.end()
    return tokens


class _Parser:
    """Recursive-descent parser; each method returns the values that can flow out."""

    def __init__(self, text: str) -> None:
        self.tokens = _tokenise(text)
        self.position = 0

    def peek(self) -> str | None:
        """The next operator, or None if the next token is not an operator."""
        if self.position < len(self.tokens):
            kind, value = self.tokens[self.position]
            return value if kind == "op" else None
        return None

    def take(self) -> tuple[str, str]:
        if self.position >= len(self.tokens):
            raise ExpressionError("unexpected end of expression")
        token = self.tokens[self.position]
        self.position += 1
        return token

    def accept(self, op: str) -> bool:
        if self.peek() == op:
            self.position += 1
            return True
        return False

    def expect(self, op: str) -> None:
        if not self.accept(op):
            raise ExpressionError(f"expected {op!r}")

    def parse(self) -> frozenset[str]:
        value = self.either()
        if self.position != len(self.tokens):
            raise ExpressionError("unexpected trailing input")
        return value.flows

    def either(self) -> _Value:
        value = self.both()
        while self.accept("||"):
            value = _Value(inner=value.flows | self.both().flows)
        return value

    def both(self) -> _Value:
        value = self.comparison()
        while self.accept("&&"):
            # `a && b` yields `a` only when it is falsy (empty), so only `b` matters.
            value = _Value(inner=self.comparison().flows)
        return value

    def comparison(self) -> _Value:
        value = self.unary()
        while self.peek() in _COMPARISONS:
            self.take()
            self.unary()
            value = _NOTHING
        return value

    def unary(self) -> _Value:
        if self.accept("!"):
            self.unary()
            return _NOTHING
        return self.postfix()

    def postfix(self) -> _Value:
        value = self.primary()
        while True:
            if self.accept("."):
                kind, name = self.take()
                if kind != "name" and name != "*":
                    raise ExpressionError("expected a property name")
                value = self.child(value, name)
            elif self.accept("["):
                value = self.child(value, self.index())
                self.expect("]")
            else:
                return value

    def index(self) -> str:
        following = self.tokens[self.position + 1 : self.position + 2]
        if following == [("op", "]")]:
            kind, text = self.take()
            return text[1:-1].replace("''", "'") if kind == "string" else "*"
        self.either()
        return "*"

    @staticmethod
    def child(value: _Value, name: str) -> _Value:
        return _Value(path=f"{value.path}.{name.lower()}") if value.path else value

    def primary(self) -> _Value:
        kind, text = self.take()
        if kind in ("string", "number"):
            return _NOTHING
        if text == "(":
            value = self.either()
            self.expect(")")
            return _Value(inner=value.flows)
        if kind != "name":
            raise ExpressionError(f"unexpected {text!r}")
        name = text.lower()
        if self.accept("("):
            return self.call(name)
        return _NOTHING if name in _CONSTANTS else _Value(path=name)

    def call(self, name: str) -> _Value:
        flows: frozenset[str] = frozenset()
        if not self.accept(")"):
            flows |= self.either().flows
            while self.accept(","):
                flows |= self.either().flows
            self.expect(")")
        if name in _SAFE_FUNCTIONS:
            return _NOTHING
        if name == "tojson":
            flows = frozenset(p if p.endswith(".**") else f"{p}.**" for p in flows)
        return _Value(inner=flows)


def flows(expression: str) -> frozenset[str]:
    """Context paths whose value can appear in the expression's output."""
    try:
        return _Parser(expression).parse()
    except (ExpressionError, RecursionError):
        # Prefer a possible false alarm to a silent miss on syntax we do not understand.
        return frozenset(p.lower() for p in _FALLBACK_PATH.findall(expression))


def find(text: str) -> list[tuple[str, str]]:
    """All expressions in ``text`` as (full text including braces, inner text)."""
    return [(match.group(0), match.group(1)) for match in EXPRESSION.finditer(text)]


def resolve(
    expression: str, env: Mapping[str, str], _seen: frozenset[str] = frozenset()
) -> set[str]:
    """Like :func:`flows`, but follows ``env.NAME`` to the value it was defined with."""
    result: set[str] = set()
    for path in flows(expression):
        name = path.removeprefix("env.")
        if path.startswith("env.") and name in env:
            if name not in _seen:
                for _, inner in find(env[name]):
                    result |= resolve(inner, env, _seen | {name})
        else:
            result.add(path)
    return result


def matches(path: str, pattern: str) -> bool:
    """Whether ``path`` reads the value described by ``pattern`` (``*`` = any segment)."""
    whole_object = path.endswith(".**")
    parts = path.removesuffix(".**").split(".")
    wanted = pattern.split(".")
    if len(parts) != len(wanted) and not (whole_object and len(parts) < len(wanted)):
        return False
    return all("*" in (a, b) or a == b for a, b in zip(parts, wanted, strict=False))
