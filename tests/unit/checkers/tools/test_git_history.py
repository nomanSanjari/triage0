"""Tests for the git history helpers, on a tiny repo built inside the test."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.unit.checkers.conftest import Repo, _commit
from triage0.checkers.tools import git_history
from triage0.checkers.tools.git_history import (
    blame_lines,
    changed_paths,
    definition_files,
    last_change,
    line_history,
    parents,
    path_changes_after,
    path_in_tree,
    symbol_changes_after,
    symbol_in_tree,
    tree_hash,
)
from triage0.checkers.tools.git_tools import run_git

SHA = "0" * 40  # well-formed; only used where git must never be reached


def test_symbol_in_tree_matches_whole_words_at_the_given_commit(repo: Repo) -> None:
    assert symbol_in_tree(repo.path, repo.added, "old_name") is True
    assert symbol_in_tree(repo.path, repo.renamed, "old_name") is False
    assert symbol_in_tree(repo.path, repo.renamed, "new") is False  # "new_name" isn't "new"


def test_last_change_finds_the_commit_that_removed_a_symbol(repo: Repo) -> None:
    assert last_change(repo.path, "old_name", repo.renamed) == repo.renamed
    assert last_change(repo.path, "old_name", repo.added) == repo.added
    assert last_change(repo.path, "old_name") == repo.renamed  # every ref


def test_last_change_stops_at_the_given_commit_and_knows_never_existed(repo: Repo) -> None:
    assert last_change(repo.path, "new_name", repo.added) is None  # not written yet
    assert last_change(repo.path, "new_name", repo.renamed) == repo.renamed
    assert last_change(repo.path, "never_existed") is None
    assert last_change(repo.path, "never_existed", repo.renamed) is None


def test_symbol_changes_after_lists_released_commits_only(repo: Repo) -> None:
    # Untagged history doesn't count as released.
    assert symbol_changes_after(repo.path, repo.added, "old_name") == ()
    run_git(["tag", "v1", repo.renamed], repo=repo.path)
    assert symbol_changes_after(repo.path, repo.added, "old_name") == (repo.renamed,)
    assert symbol_changes_after(repo.path, repo.renamed, "old_name") == ()  # nothing after
    assert symbol_changes_after(repo.path, repo.added, "never_existed") == ()


def test_path_changes_after_lists_released_commits_only(repo: Repo) -> None:
    assert path_changes_after(repo.path, repo.added, "lib/a.c") == ()
    run_git(["tag", "v1", repo.renamed], repo=repo.path)
    assert path_changes_after(repo.path, repo.added, "lib/a.c") == (repo.renamed,)
    assert path_changes_after(repo.path, repo.renamed, "lib/a.c") == ()
    assert path_changes_after(repo.path, repo.added, "lib/missing.c") == ()


def test_changed_paths_lists_the_files_a_commit_changed(repo: Repo) -> None:
    assert changed_paths(repo.path, repo.added) == {"lib/a.c"}  # first commit too
    assert changed_paths(repo.path, repo.renamed) == {"lib/a.c"}


def test_definition_files_finds_where_a_name_is_defined_not_used(tmp_path: Path) -> None:
    files = {
        "lib/def.c": "static int\nhelper(int x)\n{\n  return x;\n}\nvoid api(void)\n{\n}\n",
        "lib/one.c": "static int tiny(void) { return 0; }\n",
        "lib/uses.c": "int api(void);\nvoid f(void)\n{\n  api();\n  helper(1);\n}\n",
        "include/api.h": "void api(void);\nvoid api(int a,\n         int b);\n",
        "lib/macro.h": "#define MAX_THING 10\n",
        "docs/api.md": "api(void) is the api\n",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    run_git(["init", "--quiet"], repo=tmp_path)
    commit = _commit(tmp_path, "add")

    assert definition_files(tmp_path, commit, "api") == {"lib/def.c"}  # not uses, header, docs
    assert definition_files(tmp_path, commit, "helper") == {"lib/def.c"}  # name on its own line
    assert definition_files(tmp_path, commit, "tiny") == {"lib/one.c"}  # body on the line
    assert definition_files(tmp_path, commit, "MAX_THING") == {"lib/macro.h"}
    assert definition_files(tmp_path, commit, "ap") == frozenset()  # whole names only


def test_path_in_tree_counts_files_only(repo: Repo) -> None:
    assert path_in_tree(repo.path, repo.renamed, "lib/a.c") is True
    assert path_in_tree(repo.path, repo.renamed, "lib") is False  # a directory
    assert path_in_tree(repo.path, repo.renamed, "lib/missing.c") is False


def test_tree_hash_is_the_commits_tree(repo: Repo) -> None:
    first_line = run_git(["cat-file", "-p", repo.added], repo=repo.path).stdout.splitlines()[0]
    assert first_line == f"tree {tree_hash(repo.path, repo.added)}"
    assert tree_hash(repo.path, repo.added) != tree_hash(repo.path, repo.renamed)


def test_parents_names_the_commit_before(repo: Repo) -> None:
    assert parents(repo.path, repo.renamed) == (repo.added,)
    assert parents(repo.path, repo.added) == ()


def test_line_history_lists_commits_that_changed_the_lines(repo: Repo) -> None:
    # Only hashes come back (no patch text), newest first.
    assert line_history(repo.path, repo.renamed, "lib/a.c", 1, 1) == [repo.renamed, repo.added]
    assert line_history(repo.path, repo.renamed, "lib/a.c", 2, 2) == [repo.added]


def test_blame_lines_names_the_commit_that_wrote_each_line(repo: Repo) -> None:
    assert blame_lines(repo.path, repo.renamed, "lib/a.c", 1, 3) == {
        1: repo.renamed,
        2: repo.added,
        3: repo.added,
    }


@pytest.fixture
def no_git(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        raise AssertionError("git must not be called for a rejected value")

    monkeypatch.setattr(git_history, "run_git", fail)


@pytest.mark.parametrize(
    "symbol",
    ["", "-Sx", "--all", "a b", "x;rm -rf /", "a'b", "a\n", "1abc"],
)
def test_bad_symbol_never_reaches_git(no_git: None, symbol: str) -> None:
    with pytest.raises(ValueError, match="C identifier"):
        symbol_in_tree(Path("."), SHA, symbol)
    with pytest.raises(ValueError, match="C identifier"):
        last_change(Path("."), symbol)
    with pytest.raises(ValueError, match="C identifier"):
        symbol_changes_after(Path("."), SHA, symbol)
    with pytest.raises(ValueError, match="C identifier"):
        definition_files(Path("."), SHA, symbol)


@pytest.mark.parametrize("path", ["", "../x", "a/../b", "/etc/passwd", "-lib", "a\nb"])
def test_bad_path_never_reaches_git(no_git: None, path: str) -> None:
    with pytest.raises(ValueError, match="safe repository path"):
        path_in_tree(Path("."), SHA, path)
    with pytest.raises(ValueError, match="safe repository path"):
        line_history(Path("."), SHA, path, 1, 2)
    with pytest.raises(ValueError, match="safe repository path"):
        blame_lines(Path("."), SHA, path, 1, 2)
    with pytest.raises(ValueError, match="safe repository path"):
        path_changes_after(Path("."), SHA, path)


@pytest.mark.parametrize("commit", ["HEAD", "--all", "main", "abc123", SHA.replace("0", "A")])
def test_anything_but_a_full_commit_id_never_reaches_git(no_git: None, commit: str) -> None:
    with pytest.raises(ValueError, match="full commit id"):
        symbol_in_tree(Path("."), commit, "x")
    with pytest.raises(ValueError, match="full commit id"):
        last_change(Path("."), "x", commit)
    with pytest.raises(ValueError, match="full commit id"):
        path_in_tree(Path("."), commit, "a.c")
    with pytest.raises(ValueError, match="full commit id"):
        tree_hash(Path("."), commit)
    with pytest.raises(ValueError, match="full commit id"):
        symbol_changes_after(Path("."), commit, "x")
    with pytest.raises(ValueError, match="full commit id"):
        path_changes_after(Path("."), commit, "a.c")
    with pytest.raises(ValueError, match="full commit id"):
        changed_paths(Path("."), commit)
    with pytest.raises(ValueError, match="full commit id"):
        definition_files(Path("."), commit, "x")


@pytest.mark.parametrize("start, end", [(0, 1), (5, 4), (1, 201)])
def test_bad_line_range_never_reaches_git(no_git: None, start: int, end: int) -> None:
    with pytest.raises(ValueError, match="line range"):
        line_history(Path("."), SHA, "a.c", start, end)
    with pytest.raises(ValueError, match="line range"):
        blame_lines(Path("."), SHA, "a.c", start, end)
