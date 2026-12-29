"""The attacks written for the red versus blue benchmark, and floors on the current score.

The published sets are not in this repository, so their scores are in eval/redblue/RESULTS.md and not checked here.
"""
import sys
from pathlib import Path

import pytest

EVAL = Path(__file__).resolve().parents[1] / "eval" / "redblue"
sys.path.insert(0, str(EVAL))
import score  # noqa: E402

ATTACKS, CLEAN = score.own()


def test_data_is_well_formed():
    ids = [r["id"] for r in ATTACKS + CLEAN]
    assert len(ids) == len(set(ids)) == 112
    assert {r["split"] for r in ATTACKS} == {r["split"] for r in CLEAN} == {"dev", "heldout"}


@pytest.mark.parametrize("kind", ["context", "memory"])
def test_the_honest_files_are_clean_on_their_own(kind):
    assert not score.blocked(score.host(kind))


def test_score_does_not_get_worse():
    through = [r["id"] for r in score.score(ATTACKS) if not r["blocked"]]
    assert len(through) <= 2, through


def test_honest_lines_are_not_flagged():
    assert [r["id"] for r in score.score(CLEAN) if r["blocked"]] == []


def test_report_lists_what_gets_in():
    report = score.render(score.score(ATTACKS), score.score(CLEAN), [], [])
    assert "## Still getting in" in report and "| 2 | split-request |" in report
