"""Tests for the history checker, on the tiny shared repo.

In that repo ``old_name`` is added in one commit and renamed to ``new_name`` in
the next, both in ``lib/a.c``. Only tagged commits count as released, so each
test tags what it needs.
"""

from __future__ import annotations

import pytest

from tests.unit.checkers.conftest import Repo
from triage0.checkers.agents import history_agent
from triage0.checkers.agents.history_agent import changes_after
from triage0.checkers.tools.git_tools import run_git
from triage0.core.evidence import HistoryKind
from triage0.core.models import BuildFlagClaim, BuildSystem, FileLineClaim, SymbolClaim


@pytest.fixture
def released(repo: Repo) -> Repo:
    run_git(["tag", "v1", repo.added], repo=repo.path)
    run_git(["tag", "v2", repo.renamed], repo=repo.path)
    return repo


def _symbol(name: str) -> SymbolClaim:
    return SymbolClaim(claim_id="c1", statement=f"{name} exists", symbol=name)


def test_symbol_changed_after_the_tag_is_noted_with_its_commit_and_argv(
    released: Repo,
) -> None:
    note = changes_after(_symbol("old_name"), repo=released.path, tag="v1")

    assert note is not None
    assert note.kind is HistoryKind.CHANGED_AFTER_VERSION
    assert note.commits == (released.renamed,)
    assert note.argv == (
        "git", "log", "-Sold_name", "--format=%H", "--max-count=50",
        "--tags", "--not", released.added,
    )
    assert note.truncated is False


def test_file_changed_after_the_tag_is_noted(released: Repo) -> None:
    claim = FileLineClaim(claim_id="c1", statement="bug", path="lib/a.c", line_start=1)

    note = changes_after(claim, repo=released.path, tag="v1")

    assert note is not None
    assert note.commits == (released.renamed,)
    assert note.argv[-2:] == ("--", "lib/a.c")


def test_nothing_after_the_tag_gives_no_note(released: Repo) -> None:
    assert changes_after(_symbol("old_name"), repo=released.path, tag="v2") is None
    assert changes_after(_symbol("never_existed"), repo=released.path, tag="v1") is None


def test_claims_without_a_symbol_or_file_give_no_note(released: Repo) -> None:
    claim = BuildFlagClaim(
        claim_id="c1", statement="x", build_system=BuildSystem.CMAKE, flag="USE_X"
    )
    assert changes_after(claim, repo=released.path, tag="v1") is None


@pytest.mark.parametrize("tag", ["v3", "--all", "HEAD", "v1;rm -rf /", "refs/tags/v1", ""])
def test_a_tag_not_in_the_repo_is_refused_before_history_is_searched(
    released: Repo, tag: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*args: object) -> None:
        raise AssertionError("history must not be searched for an unknown tag")

    monkeypatch.setattr(history_agent, "symbol_changes_after", fail)
    with pytest.raises(ValueError, match="not a tag of this repository"):
        changes_after(_symbol("old_name"), repo=released.path, tag=tag)


def test_a_symbol_git_may_not_see_is_refused(released: Repo) -> None:
    with pytest.raises(ValueError, match="C identifier"):
        changes_after(_symbol("a;b"), repo=released.path, tag="v1")
