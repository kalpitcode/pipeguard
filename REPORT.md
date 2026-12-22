# PipeGuard: project report

## The problem

GitHub Actions workflows build, test and release software, often with access to secrets and write access to the repository. A small mistake in one can let a stranger run commands there, just by opening a pull request or leaving a comment.

PipeGuard reads workflow files, without running them, and reports four kinds of mistake: script injection, excessive token permissions, unpinned third-party actions, and privileged workflows that check out pull request code.

## The main design decision

A text search for dangerous values raises too many false alarms. Both of these lines mention a branch name chosen by an outsider:

```yaml
- run: echo "${{ github.head_ref }}"             # outputs the name: dangerous
- run: echo "${{ github.head_ref == 'main' }}"   # outputs true or false: safe
```

PipeGuard therefore parses each expression and works out which values can reach its output. If it meets syntax it does not understand, it assumes the worst, because a false alarm is cheaper than a silent miss.

## Evaluation

**Workflows.** The test set has 24 workflows from 24 well-known open-source projects. They were drawn from 405 candidates in 39 projects with a fixed random seed. Twelve were chosen because they contain a risky trigger or mention pull request, issue or comment data, and twelve are ordinary. Files over 250 lines were left out.

**Labels.** Each workflow has one yes/no label per rule, 96 in total. They were drafted with an AI assistant and reviewed by the author before any scanner was run on the files.

**Results.**

| Rule | Real problems | Found | False alarms |
|---|---|---|---|
| PG001 script injection | 1 | 1 | 0 |
| PG002 excessive permissions | 0 | - | 0 |
| PG003 unpinned action | 3 | 3 | 0 |
| PG004 untrusted checkout | 0 | - | 0 |

## What the results do not show

- Four real problems are too few to estimate a detection rate.
- PG002 and PG004 had no real examples in this set, so it only tests them for false alarms.
- The labels use the same definitions as the scanner, and an AI assistant helped with both, so the labels are not fully independent.
- These projects are well maintained, so the results say nothing about how common the problems are elsewhere.

The mature scanner zizmor was run on the same files. It raised 10 alarms that these labels count as false, mostly because it warns about any risky trigger, while PG004 requires pull request code to be checked out. It also stayed silent on one labelled problem that the project had told it to ignore. This shows a difference in definitions, not that PipeGuard is better.

## Blind spots found and fixed

1. **Workflow inputs.** On GitHub's public starter workflows, zizmor reported a script that pasted in text typed by the person starting the workflow. PipeGuard had missed it. It now reports free-text inputs at low severity, and skips types such as booleans that cannot carry a command.
2. **Parallel steps.** Labelling a real workflow showed that steps can be grouped under `parallel:`. PipeGuard ignored everything inside such a group. A failing test confirmed it, and one change to how steps are listed fixed it for all four rules.
3. **Redefined variables.** A variable redefined from itself (`BODY: ${{ env.BODY }}`) hid the dangerous original. Each `env:` level is now searched separately, from the inside out.
4. **Plain git commands.** Pull request code fetched with `git checkout "$SHA"` went unnoticed. PG004 now recognises git commands that use a pull request's commit, branch or repository address.
5. **Hostile files.** A 31 KB file of unclosed expressions took 6.6 seconds to search. It now takes about 0.01 seconds, and files over 1 MB are refused.

The last three came from a code review after the evaluation above. The scores did not change after the fixes, so the benchmark would not have revealed them.

## Limitations

PipeGuard does not follow values through step or job outputs, does not scan composite actions, and cannot judge whether an `if:` condition really keeps outsiders out. The README has the full list.

## How it was built

The code, tests and this report were written with substantial help from an AI assistant.
