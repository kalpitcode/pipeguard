# Benchmark results

24 workflows, 96 labels.

## PipeGuard 0.1.0

| Rule | Correct alarms | False alarms | Misses | Precision | Recall |
|---|---|---|---|---|---|
| PG001 | 1 | 0 | 0 | 100% (1/1) | 100% (1/1) |
| PG002 | 0 | 0 | 0 | n/a | n/a |
| PG003 | 3 | 0 | 0 | 100% (3/3) | 100% (3/3) |
| PG004 | 0 | 0 | 0 | n/a | n/a |
| All | 4 | 0 | 0 | 100% (4/4) | 100% (4/4) |

Disagreements with the labels:

- none

## zizmor 1.33.1

| Rule | Correct alarms | False alarms | Misses | Precision | Recall |
|---|---|---|---|---|---|
| PG001 | 1 | 0 | 0 | 100% (1/1) | 100% (1/1) |
| PG002 | 0 | 0 | 0 | n/a | n/a |
| PG003 | 2 | 3 | 1 | 40% (2/5) | 67% (2/3) |
| PG004 | 0 | 7 | 0 | 0% (0/7) | n/a |
| All | 3 | 10 | 1 | 23% (3/13) | 75% (3/4) |

Disagreements with the labels:

- astral-sh-ruff-memory_report.yaml PG003: miss
- cli-cli-triage-scheduled-tasks.yml PG004: false alarm
- django-django-labels.yml PG003: false alarm
- django-django-labels.yml PG004: false alarm
- grafana-grafana-commands.yml PG004: false alarm
- nodejs-node-commit-lint.yml PG004: false alarm
- rails-rails-labeler.yml PG003: false alarm
- scikit-learn-scikit-learn-bot-lint-comment.yml PG003: false alarm
- scikit-learn-scikit-learn-bot-lint-comment.yml PG004: false alarm
- storybookjs-storybook-claude.yml PG004: false alarm
- vuejs-core-size-report.yml PG004: false alarm

zizmor's audits define some problems more broadly than PipeGuard's rules, and these labels follow PipeGuard's definitions, so this is not a ranking of the two tools. zizmor ran in its default mode; its pedantic mode reports more.
