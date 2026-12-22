import textwrap

import pytest

from pipeguard.rules import scan
from pipeguard.workflow import parse

SHA = "a" * 40


def check(source, rule=None):
    findings = scan(parse(textwrap.dedent(source), "test.yml"))
    return [f for f in findings if rule is None or f.rule == rule]


def steps(body, trigger="issue_comment", extra=""):
    """A minimal workflow with safe permissions around the given steps."""
    return (
        f"on: {trigger}\npermissions: {{}}\n{extra}jobs:\n  test:\n"
        "    runs-on: ubuntu-latest\n    steps:\n"
        + textwrap.indent(textwrap.dedent(body).strip("\n"), "      ")
        + "\n"
    )


# --- PG001: script injection


def test_injection_reports_the_exact_line():
    source = steps("""
        - run: |
            echo hello
            echo "${{ github.event.comment.body }}"
        """)
    [finding] = check(source)
    assert (finding.rule, finding.severity) == ("PG001", "high")
    assert "github.event.comment.body" in source.splitlines()[finding.line - 1]


@pytest.mark.parametrize(
    ("trigger", "context", "severity"),
    [
        ("pull_request_target", "github.event.pull_request.title", "high"),
        ("pull_request", "github.event.pull_request.title", "medium"),
        ("[push, pull_request_target]", "github.head_ref", "high"),
        ("issues", "github.event.issue.body", "high"),
        ("push", "github.event.head_commit.message", "medium"),
        ("workflow_run", "github.event.workflow_run.head_branch", "high"),
        ("workflow_call", "github.head_ref", "medium"),
        ("push", "github.head_ref", "low"),
    ],
)
def test_injection_severity_depends_on_trigger(trigger, context, severity):
    [finding] = check(steps(f"- run: echo ${{{{ {context} }}}}", trigger))
    assert (finding.rule, finding.severity) == ("PG001", severity)


@pytest.mark.parametrize(
    "script",
    [
        "echo ${{ github.sha }}",
        "echo ${{ github.event.issue.number }}",
        "echo ${{ contains(github.event.comment.body, '/deploy') }}",
        "echo ${{ secrets.TOKEN }}",
        "echo github.event.comment.body",
    ],
)
def test_safe_scripts(script):
    assert check(steps(f'- run: "{script}"')) == []


def test_env_variable_read_by_the_shell_is_safe():
    assert check(steps("""
        - run: echo "$BODY"
          env:
            BODY: ${{ github.event.comment.body }}
        """)) == []


@pytest.mark.parametrize("level", ["workflow", "step"])
def test_env_pasted_back_through_an_expression_is_unsafe(level):
    extra = "env: {BODY: '${{ github.event.comment.body }}'}\n" if level == "workflow" else ""
    step_env = "" if extra else "\n  env: {BODY: '${{ github.event.comment.body }}'}"
    [finding] = check(steps("- run: echo ${{ env.BODY }}" + step_env, extra=extra))
    assert finding.rule == "PG001"


def test_env_redefined_from_itself_is_still_unsafe():
    source = steps(
        "- run: echo ${{ env.BODY }}\n  env: {BODY: '${{ env.BODY }}'}",
        extra="env: {BODY: '${{ github.event.comment.body }}'}\n",
    )
    [finding] = check(source)
    assert (finding.rule, finding.severity) == ("PG001", "high")


def test_inner_env_overrides_outer_env():
    source = steps(
        "- run: echo ${{ env.BODY }}\n  env: {BODY: fixed}",
        extra="env: {BODY: '${{ github.event.comment.body }}'}\n",
    )
    assert check(source) == []


def test_github_script_is_a_sink_but_other_inputs_are_not():
    [finding] = check(steps("""
        - uses: actions/github-script@v7
          with:
            script: console.log("${{ github.event.comment.body }}")
        - uses: actions/labeler@v5
          with:
            script: ${{ github.event.comment.body }}
        """))
    assert "JavaScript" in finding.message


@pytest.mark.parametrize("event", ["workflow_dispatch", "workflow_call"])
@pytest.mark.parametrize("context", ["inputs.Name", "github.event.inputs.name", "toJSON(inputs)"])
@pytest.mark.parametrize(
    ("definition", "expected"),
    [("{type: string}", ["low"]), ("", ["low"]), ("{type: boolean}", []), ("{type: choice}", [])],
)
def test_workflow_inputs(event, context, definition, expected):
    if context == "toJSON(inputs)":
        expected = ["low"]  # The whole object is printed, so be cautious.
    trigger = f"{{{event}: {{inputs: {{name: {definition}}}}}}}"
    found = check(steps(f"- run: echo ${{{{ {context} }}}}", trigger))
    assert [(f.rule, f.severity) for f in found] == [("PG001", level) for level in expected]


def test_input_mixed_with_attacker_text_keeps_the_higher_severity():
    [finding] = check(steps("- run: echo ${{ inputs.ref || github.event.comment.body }}"))
    assert finding.severity == "high"


# --- PG002: permissions


@pytest.mark.parametrize(
    ("top", "job", "expected"),
    [
        ("", "", ["medium"]),
        ("permissions: write-all", "", ["high"]),
        ("permissions: read-all", "", []),
        ("permissions: {}", "", []),
        ("permissions: {contents: read}", "", []),
        ("permissions: {contents: write}", "", []),
        ("", "permissions: {contents: write}", []),
        ("", "permissions: write-all", ["high"]),
    ],
)
def test_permissions_single_job(top, job, expected):
    source = f"on: push\n{top}\njobs:\n  a:\n    runs-on: x\n    {job}\n    steps: [{{run: ls}}]\n"
    assert [f.severity for f in check(source, "PG002")] == expected


def test_workflow_wide_write_access_with_several_jobs():
    source = """
        on: push
        permissions: {contents: write, issues: read}
        jobs:
          a: {runs-on: x, steps: [{run: ls}]}
          b: {runs-on: x, permissions: {}, steps: [{run: ls}]}
        """
    [finding] = check(source, "PG002")
    assert finding.severity == "low"
    assert "contents" in finding.message and "issues" not in finding.message
    assert finding.message.endswith("inherit it: a.")


# --- PG003: unpinned actions


@pytest.mark.parametrize(
    ("uses", "severity"),
    [
        ("someone/action@v1", "medium"),
        ("someone/action@1.2.3", "medium"),
        ("someone/action@main", "high"),
        ("someone/action@abc1234", "high"),
        ("someone/action/sub/dir@v2", "medium"),
        ("docker://alpine:3.20", "medium"),
        (f"someone/action@{SHA}", None),
        (f"docker://alpine@sha256:{'b' * 64}", None),
        ("actions/checkout@v4", None),
        ("github/codeql-action/init@v3", None),
        ("./.github/actions/local", None),
        ("$/.github/actions/local", None),
    ],
)
def test_unpinned(uses, severity):
    found = [f.severity for f in check(steps(f"- uses: {uses}", "push"))]
    assert found == ([severity] if severity else [])


def test_version_like_reference_is_not_assumed_to_be_a_tag():
    [finding] = check(steps("- uses: someone/action@2.x", "push"))
    assert "tag or branch" in finding.message


def test_unpinned_reusable_workflow():
    source = """
        on: push
        permissions: {}
        jobs:
          call:
            uses: someone/repo/.github/workflows/build.yml@main
        """
    [finding] = check(source)
    assert (finding.rule, finding.line) == ("PG003", 6)


# --- PG004: untrusted checkout

CHECKOUT = """
- uses: actions/checkout@v4
  with:
    ref: ${{ github.event.pull_request.head.sha }}
"""


@pytest.mark.parametrize(
    ("after", "severity"),
    [
        ("- run: npm ci", "high"),
        ("- run: sudo make install", "high"),
        ("- run: CI=1 python setup.py", "high"),
        ("- run: cd app && ./build.sh", "high"),
        ("- uses: ./.github/actions/build", "high"),
        ("- uses: $/.github/actions/build", "high"),
        ("- run: echo done", "medium"),
        ("- run: echo go make npm", "medium"),
        ("", "medium"),
    ],
)
def test_untrusted_checkout(after, severity):
    [finding] = check(steps(CHECKOUT + after, "pull_request_target"))
    assert (finding.rule, finding.severity) == ("PG004", severity)


def test_commands_before_the_checkout_do_not_count():
    [finding] = check(steps("- run: npm ci" + CHECKOUT, "pull_request_target"))
    assert finding.severity == "medium"


@pytest.mark.parametrize(
    ("trigger", "step"),
    [
        ("pull_request", CHECKOUT),
        ("pull_request_target", "- uses: actions/checkout@v4"),
        ("pull_request_target", "- uses: actions/checkout@v4\n  with: {ref: main}"),
        (
            "pull_request_target",
            "- uses: actions/checkout@v4\n"
            "  with: {ref: '${{ github.event.pull_request.base.sha }}'}",
        ),
    ],
)
def test_safe_checkouts(trigger, step):
    assert check(steps(step + "\n- run: make", trigger)) == []


@pytest.mark.parametrize(
    ("trigger", "step"),
    [
        (
            "issue_comment",
            "- uses: actions/checkout@v4\n"
            "  with: {ref: 'refs/pull/${{ github.event.issue.number }}/head'}",
        ),
        (
            "workflow_run",
            "- uses: actions/checkout@v4\n"
            "  with: {ref: '${{ github.event.workflow_run.head_sha }}'}",
        ),
        (
            "pull_request_target",
            "- uses: actions/checkout@v4\n"
            "  with: {repository: '${{ github.event.pull_request.head.repo.full_name }}'}",
        ),
        ("issue_comment", "- run: gh pr checkout $NUMBER"),
        ("issue_comment", "- run: git fetch origin pull/$NUMBER/head:pr"),
        (
            "pull_request_target",
            "- uses: actions/checkout@v4\n  env: {REF: '${{ github.head_ref }}'}\n"
            "  with: {ref: '${{ env.REF }}'}",
        ),
    ],
)
def test_other_ways_to_fetch_pull_request_code(trigger, step):
    [finding] = check(steps(step + "\n- run: make", trigger), "PG004")
    assert finding.severity == "high"


SHA_ENV = "  env: {SHA: '${{ github.event.pull_request.head.sha }}'}\n"


@pytest.mark.parametrize(
    "script",
    [
        'git fetch origin "$SHA" && git checkout "$SHA"',
        "git -C app checkout ${SHA}",
        "git switch --detach $env:SHA",
        "git fetch origin $SHA && git checkout FETCH_HEAD",
        "git checkout ${{ github.event.pull_request.head.sha }}",
        "git clone -b ${{ github.head_ref }} https://example.com/x",
        "git clone ${{ github.event.pull_request.head.repo.clone_url }}",
        "git checkout ${{ env.SHA }}",
    ],
)
def test_plain_git_checkout_of_pull_request_code(script):
    body = f"- run: |\n    {script}\n    npm ci\n{SHA_ENV}"
    [finding] = check(steps(body, "pull_request_target"), "PG004")
    assert finding.severity == "high"
    assert finding.line == 8


def test_code_on_the_same_line_as_the_checkout_counts():
    body = f'- run: git checkout "$SHA" && npm ci\n{SHA_ENV}'
    [finding] = check(steps(body, "pull_request_target"))
    assert finding.severity == "high"


@pytest.mark.parametrize(
    "script",
    [
        "git checkout main",
        "git fetch origin $SHA",
        "git diff $SHA",
        "git checkout $SHA_OF_BASE",
        "echo git status; echo $SHA",
        "echo $SHA",
    ],
)
def test_git_commands_that_do_not_check_out_pull_request_code(script):
    body = f"- run: |\n    {script}\n    npm ci\n{SHA_ENV}"
    assert check(steps(body, "pull_request_target"), "PG004") == []


def test_shell_checkout_and_execution_in_one_script():
    source = steps("""
        - run: |
            echo start
            gh pr checkout 5
            npm test
        """)
    [finding] = check(source)
    assert finding.severity == "high"
    assert "gh pr checkout" in source.splitlines()[finding.line - 1]


def test_condition_is_mentioned():
    source = steps(CHECKOUT, "pull_request_target").replace(
        "    runs-on", "    if: github.actor == 'me'\n    runs-on"
    )
    assert "`if:` condition" in check(source)[0].message


# --- Parallel step groups


def test_steps_inside_parallel_are_checked():
    source = steps("""
        - parallel:
            - uses: someone/action@main
        """, "push")
    [finding] = check(source)
    assert finding.rule == "PG003"


def test_parallel_steps_keep_their_place_in_the_job():
    source = steps(CHECKOUT + """
- parallel:
    - run: echo "${{ github.head_ref }}"
    - run: npm ci
""", "pull_request_target")
    assert [(f.rule, f.severity) for f in check(source)] == [("PG004", "high"), ("PG001", "high")]


# --- Suppression


def test_suppression_only_hides_the_named_rule():
    line = "- uses: someone/action@v1  # pipeguard: ignore[{}]"
    assert check(steps(line.format("PG003"), "push")) == []
    assert check(steps(line.format("PG001, PG003"), "push")) == []
    assert len(check(steps(line.format("PG001"), "push"))) == 1


# --- Odd but legal, or broken, structures must never crash


@pytest.mark.parametrize(
    "jobs",
    [
        "jobs:",
        "jobs: []",
        "jobs: {a: }",
        "jobs: {a: {steps: }}",
        "jobs: {a: {steps: text}}",
        "jobs: {a: {steps: [text, 1, null, []]}}",
        "jobs: {a: {steps: [{run: [x]}, {uses: {a: b}}, {uses: actions/checkout@v4, with: text}]}}",
        "jobs: {a: {steps: [{parallel: text}, {parallel: }, {parallel: [1, null]}]}}",
        "jobs: {a: {env: text, permissions: [x], uses: ''}}",
    ],
)
def test_malformed_workflows_do_not_crash(jobs):
    for trigger in ("on: pull_request_target", "on:", "on: [1, {a: b}]", "on: {push: }"):
        check(f"{trigger}\n{jobs}\n")
