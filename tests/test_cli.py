import json
import subprocess
import sys
from pathlib import Path

import pytest

from pipeguard.cli import main
from pipeguard.workflow import NotAWorkflow, WorkflowError, parse

ROOT = Path(__file__).parents[1]
CLEAN = "on: push\npermissions: {}\njobs: {a: {runs-on: x, steps: [{run: ls}]}}\n"
UNPINNED = CLEAN.replace("run: ls", "uses: someone/action@v1")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    return folder


def test_clean_repository(repo, capsys):
    (repo / "ci.yml").write_text(CLEAN)
    assert main([]) == 0
    assert "1 workflow(s) scanned: 0 high, 0 medium, 0 low" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("fail_on", "code"), [("low", 1), ("medium", 1), ("high", 0), ("never", 0)]
)
def test_fail_on(repo, fail_on, code):
    (repo / "ci.yml").write_text(UNPINNED)
    assert main(["--fail-on", fail_on]) == code


def test_json_output(repo, capsys):
    (repo / "ci.yaml").write_text(UNPINNED)
    main(["--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data["findings"][0]["rule"] == "PG003"
    assert data["findings"][0]["path"] == ".github/workflows/ci.yaml"


def test_sarif_written_to_file(repo, tmp_path):
    (repo / "my ci.yml").write_text(UNPINNED)
    output = tmp_path / "out.sarif"
    main(["--format", "sarif", "--output", str(output)])
    run = json.loads(output.read_text(encoding="utf-8"))["runs"][0]
    location = run["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == ".github/workflows/my%20ci.yml"
    assert location["region"]["startLine"] == 3
    assert run["results"][0]["level"] == "warning"
    assert {rule["id"] for rule in run["tool"]["driver"]["rules"]} == {
        "PG001", "PG002", "PG003", "PG004",
    }  # fmt: skip


def test_broken_file_is_an_error_but_others_are_still_scanned(repo, capsys):
    (repo / "bad.yml").write_text("on: [push\njobs: {")
    (repo / "good.yml").write_text(UNPINNED)
    assert main([]) == 2
    output = capsys.readouterr().out
    assert "bad.yml: invalid YAML" in output and "PG003" in output


def test_non_workflow_yaml_is_skipped_in_plain_folders(tmp_path, capsys):
    (tmp_path / "config.yml").write_text("a: 1")
    (tmp_path / "ci.yml").write_text(CLEAN)
    assert main([str(tmp_path)]) == 0
    assert "1 YAML file(s) skipped" in capsys.readouterr().out


def test_oversized_file_is_refused(repo, capsys):
    (repo / "ci.yml").write_text(CLEAN + "#" * 1_100_000)
    assert main([]) == 2
    assert "too large" in capsys.readouterr().out


def test_report_that_cannot_be_saved(repo, tmp_path, capsys):
    (repo / "ci.yml").write_text(CLEAN)
    assert main(["--output", str(tmp_path / "missing" / "out.txt")]) == 2
    assert "cannot write report" in capsys.readouterr().err


def test_missing_and_empty_targets(tmp_path):
    assert main([str(tmp_path / "missing")]) == 2
    assert main([str(tmp_path)]) == 2


def test_same_file_is_scanned_once(repo, capsys):
    (repo / "ci.yml").write_text(CLEAN)
    main([".", str(repo / "ci.yml")])
    assert "1 workflow(s) scanned" in capsys.readouterr().out


def test_control_characters_never_reach_the_terminal(repo, capsys):
    (repo / "ci.yml").write_text(CLEAN.replace("run: ls", 'uses: "a/b@\\e[2J\\u202Ev1"'))
    main([])
    output = capsys.readouterr().out
    assert "\x1b" not in output and "\u202e" not in output and "\\x1b[2J" in output


def test_utf8_with_bom_and_crlf(repo):
    (repo / "ci.yml").write_bytes(b"\xef\xbb\xbf" + CLEAN.replace("\n", "\r\n").encode())
    assert main([]) == 0


def test_invalid_encoding_is_reported(repo, capsys):
    (repo / "ci.yml").write_bytes(b"on: push\nname: \xff\xfe\n")
    assert main([]) == 2
    assert "cannot read file" in capsys.readouterr().out


@pytest.mark.parametrize("source", ["", "text", "[]", "on: push", "jobs: {}"])
def test_not_a_workflow(source):
    with pytest.raises(NotAWorkflow):
        parse(source)


@pytest.mark.parametrize("source", ["a: &x [*x]", "[" * 5000, "a: !!python/object:os.system {"])
def test_hostile_yaml_is_rejected_cleanly(source):
    with pytest.raises(WorkflowError):
        parse(source)


def test_examples_behave_as_documented():
    for path in sorted((ROOT / "examples" / "safe").glob("*.yml")):
        assert main([str(path)]) == 0, path.name
    for path in sorted((ROOT / "examples" / "vulnerable").glob("*.yml")):
        assert main([str(path)]) == 1, path.name


def test_module_entry_point():
    done = subprocess.run(
        [sys.executable, "-m", "pipeguard", "--version"], capture_output=True, text=True, check=True
    )
    assert done.stdout.startswith("pipeguard ")
