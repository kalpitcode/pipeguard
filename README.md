# PipeGuard

A static security scanner for GitHub Actions workflows. It reads workflow files, never runs them, and explains each problem and its fix.

| Rule | Finds | Why it matters |
|---|---|---|
| PG001 | Untrusted text inserted into a script | A pull request title can become a shell command |
| PG002 | Token permissions that are missing or too broad | A compromised step can change the repository |
| PG003 | Third-party actions not pinned to a commit hash | A tag can be moved to malicious code |
| PG004 | Privileged workflows that check out pull request code | A stranger's code can run next to your secrets |

## Quick start

Requires Python 3.10 or newer. On Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev,benchmark]"
.venv\Scripts\pipeguard examples\vulnerable
.venv\Scripts\pipeguard examples\safe
```

On Linux or macOS, use `.venv/bin/` instead of `.venv\Scripts\`.

## Usage

```
pipeguard [PATH ...] [--format text|json|sarif] [--output FILE] [--fail-on low|medium|high|never]
```

Give it a repository, a folder or a single file. In a repository it scans `.github/workflows`.

| Exit code | Meaning |
|---|---|
| 0 | No findings at or above `--fail-on` |
| 1 | At least one such finding |
| 2 | Something could not be scanned |

To accept a finding, add a comment on the reported line: `# pipeguard: ignore[PG003]`.

## How it works

1. **`workflow.py`** reads the YAML and keeps the line number of every value.
2. **`expressions.py`** parses `${{ }}` expressions and works out which values reach the output.
3. **`rules.py`** runs the four checks.
4. **`report.py`** and **`cli.py`** produce the output and exit code.

Step 2 is what separates PipeGuard from a text search. Both lines below mention the branch name, which an attacker chooses, but only the first is dangerous:

```yaml
- run: echo "${{ github.head_ref || github.ref_name }}"   # prints the name: reported
- run: echo "${{ github.head_ref == 'main' }}"            # prints true or false: not reported
```

It also follows `env.NAME` back to where the variable was defined, because `${{ env.TITLE }}` is as unsafe as the value stored in it.

Severity depends on the trigger. The same injection is high on `pull_request_target`, which has access to secrets, and medium on `pull_request`, which does not for forks. Free-text workflow inputs are low, because usually only people with write access can start those workflows.

## Measuring accuracy

1. Put 20-30 public workflows in `benchmark/workflows`.
2. Run `python benchmark/score.py --init` to create `benchmark/labels.csv`.
3. Write `yes` or `no` in every row **before** running any scanner on those files.
4. Run `python benchmark/score.py`. It writes precision, recall and every disagreement to `benchmark/results.md`.

The labels were drafted with an AI assistant, which also helped write the scanner, and then reviewed by the project author. Both steps happened before any scanner was run on those files.

If [zizmor](https://github.com/zizmorcore/zizmor) is installed, it is scored on the same labels. It is a mature tool that covers far more than PipeGuard. The two define some problems differently, so the disagreements are more informative than the totals.

[REPORT.md](REPORT.md) explains the current results and what they do not show.

## Limitations

- Values passed through step outputs, job outputs, or `$GITHUB_ENV` are not followed, nor are values a caller passes to a reusable workflow.
- PG001 checks `run:` and `actions/github-script`. Other actions that run their inputs as code are not covered.
- Composite actions (`action.yml`) are not scanned.
- PG003 trusts actions owned by `actions` and `github`, and does not check job container images.
- PG002 does not question a single job that asks for many write permissions, because it cannot know what the job needs.
- PG004 decides whether code is executed from a list of common commands, and cannot judge whether an `if:` condition is a real safeguard.

Files over 1 MB are refused.

## Tests

```
pytest
ruff check .
```

## Licence

PipeGuard is released under the [MIT licence](LICENSE). The workflows in `benchmark/workflows` belong to their own projects.
