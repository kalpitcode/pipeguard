import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "benchmark" / "score.py"
SPEC = importlib.util.spec_from_file_location("score", SCRIPT)
score = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(score)

WORKFLOW = "on: push\npermissions: {}\njobs: {a: {runs-on: x, steps: [{uses: a/b@v1}]}}\n"


@pytest.fixture
def labels(tmp_path, monkeypatch):
    monkeypatch.setattr(score, "find_zizmor", lambda: None)
    (tmp_path / "one.yml").write_text(WORKFLOW)
    path = tmp_path / "labels.csv"
    score.init(tmp_path, path)
    return path


def test_blank_labels_are_refused(labels, tmp_path):
    with pytest.raises(SystemExit, match="must be yes or no"):
        score.score(tmp_path, labels, tmp_path / "results.md")


def test_init_keeps_existing_answers(labels, tmp_path):
    labels.write_text(labels.read_text().replace("PG003,", "PG003,yes"))
    (tmp_path / "two.yml").write_text(WORKFLOW)
    score.init(tmp_path, labels)
    text = labels.read_text()
    assert "one.yml,PG003,yes" in text and text.count("two.yml") == 4


def test_scores_count_hits_false_alarms_and_misses(labels, tmp_path):
    labels.write_text(
        "file,rule,vulnerable,notes\n"
        "one.yml,PG001,yes,\none.yml,PG002,no,\none.yml,PG003,yes,\none.yml,PG004,no,\n"
    )
    output = tmp_path / "results.md"
    score.score(tmp_path, labels, output)
    text = output.read_text()
    assert "| PG003 | 1 | 0 | 0 | 100% (1/1) | 100% (1/1) |" in text
    assert "| All | 1 | 0 | 1 | 100% (1/1) | 50% (1/2) |" in text
    assert "- one.yml PG001: miss" in text


def test_results_name_the_version(labels, tmp_path):
    labels.write_text("file,rule,vulnerable,notes\none.yml,PG003,yes,\n")
    output = tmp_path / "results.md"
    score.score(tmp_path, labels, output)
    assert f"## PipeGuard {score.__version__}" in output.read_text()


def test_false_alarm_is_counted(labels, tmp_path):
    labels.write_text("file,rule,vulnerable,notes\none.yml,PG003,no,\n")
    output = tmp_path / "results.md"
    score.score(tmp_path, labels, output)
    assert "- one.yml PG003: false alarm" in output.read_text()
