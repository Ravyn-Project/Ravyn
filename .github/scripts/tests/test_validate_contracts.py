"""Tests for the contracts validator itself.

The fixtures use a toy schema ("toy_message") that has nothing to do with
any real Ravyn contract; they only prove the validator catches problems.
"""

import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))

from validate_contracts import main  # noqa: E402


def test_good_contracts_pass():
    assert main(HERE / "fixtures" / "contracts") == 0


def test_bad_sample_fails():
    assert main(HERE / "fixtures_bad" / "contracts") == 1


def test_empty_contracts_pass(tmp_path):
    (tmp_path / "samples").mkdir()
    assert main(tmp_path) == 0


def test_samples_without_schema_fail(tmp_path):
    orphan = tmp_path / "samples" / "no_schema_message"
    orphan.mkdir(parents=True)
    (orphan / "one.json").write_text("{}", encoding="utf-8")
    assert main(tmp_path) == 1
