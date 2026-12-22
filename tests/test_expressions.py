import pytest

from pipeguard.expressions import find, flows, matches, resolve


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("github.head_ref", {"github.head_ref"}),
        ("GitHub.Head_Ref", {"github.head_ref"}),
        ("github['head_ref']", {"github.head_ref"}),
        ("github.event['issue'].title", {"github.event.issue.title"}),
        ("github.event.commits[0].message", {"github.event.commits.*.message"}),
        ("github.event.commits.*.message", {"github.event.commits.*.message"}),
        ("github.head_ref || github.ref_name", {"github.head_ref", "github.ref_name"}),
        ("(github.head_ref)", {"github.head_ref"}),
        ("format('{0}-x', github.head_ref)", {"github.head_ref"}),
        ("join(github.event.commits.*.message, ',')", {"github.event.commits.*.message"}),
        ("toJSON(github.event)", {"github.event.**"}),
        ("fromJSON(toJSON(github.event)).issue", {"github.event.**"}),
        ("true && github.head_ref", {"github.head_ref"}),
        ("matrix[github.head_ref]", {"matrix.*"}),
    ],
)
def test_values_that_reach_the_output(expression, expected):
    assert flows(expression) == expected


@pytest.mark.parametrize(
    "expression",
    [
        "github.head_ref == 'main'",
        "'main' != github.head_ref",
        "!github.head_ref",
        "contains(github.event.issue.title, 'bug')",
        "startsWith(github.head_ref, 'release/')",
        "github.head_ref && 'yes' || 'no'",
        "(github.head_ref == 'a') && 1 || -2.5",
        "'github.head_ref'",
        "'it''s github.head_ref'",
        "true",
        "hashFiles('**/package-lock.json')",
        "success()",
    ],
)
def test_values_that_cannot_reach_the_output(expression):
    assert flows(expression) == frozenset()


@pytest.mark.parametrize(
    "broken", ["github.head_ref ||", "github.head_ref ?? 'x'", "(github.head_ref"]
)
def test_unknown_syntax_is_treated_as_unsafe(broken):
    assert "github.head_ref" in flows(broken)


def test_very_deep_nesting_does_not_crash():
    assert flows("(" * 20_000 + "github.head_ref" + ")" * 20_000) == {"github.head_ref"}


def test_find_handles_braces_inside_strings():
    assert find("a ${{ format('}}', github.actor) }} b ${{ x }}") == [
        ("${{ format('}}', github.actor) }}", " format('}}', github.actor) "),
        ("${{ x }}", " x "),
    ]


def test_env_is_followed_through_several_levels():
    env = {"a": "${{ env.B }}", "b": "x-${{ github.head_ref }}"}
    assert resolve("env.A", env) == {"github.head_ref"}


def test_env_cycles_terminate():
    assert resolve("env.a", {"a": "${{ env.b }}", "b": "${{ env.a }}"}) == set()


def test_unknown_env_is_kept():
    assert resolve("env.OTHER", {}) == {"env.other"}


@pytest.mark.parametrize(
    ("path", "pattern", "expected"),
    [
        ("github.event.issue.title", "github.event.issue.title", True),
        ("github.event.issue.number", "github.event.issue.title", False),
        ("github.event.issue", "github.event.issue.title", False),
        ("github.event.issue.**", "github.event.issue.title", True),
        ("github.event.pusher.**", "github.event.issue.title", False),
        ("github.**", "github.head_ref", True),
        ("github.event.commits.*.message", "github.event.commits.*.message", True),
        ("github.event.commits.*.id", "github.event.commits.*.message", False),
    ],
)
def test_matches(path, pattern, expected):
    assert matches(path, pattern) is expected
