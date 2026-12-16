"""Tests for the history checker, on the tiny shared repo.

In that repo ``old_name`` is added in one commit and renamed to ``new_name`` in
the next, both in ``lib/a.c``. Only tagged commits count as released, so each
test tags what it needs.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.unit.checkers.conftest import Repo
from triage0.checkers.agents import history_agent
from triage0.checkers.agents.history_agent import (
    MAX_SYMBOL_FILES,
    advisory_notes,
    changes_after,
    history_for,
)
from triage0.checkers.tools.git_tools import run_git
from triage0.core.evidence import HistoryKind
from triage0.core.models import BuildFlagClaim, BuildSystem, FileLineClaim, SymbolClaim
from triage0.storage.indexers.osv_advisories import OsvVulnerability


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


# --- 3.2b: advisories ---------------------------------------------------------


@pytest.fixture
def versioned(repo: Repo) -> Repo:
    """Release tags with versions: 1.0.0 is the reported one, 1.1.0 has the fix."""

    run_git(["tag", "curl-1_0_0", repo.added], repo=repo.path)
    run_git(["tag", "curl-1_1_0", repo.renamed], repo=repo.path)
    return repo


def _advisory(fix: str, *, introduced: str = "0.9.0", last: str = "1.0.0") -> OsvVulnerability:
    """An advisory shaped like curl's vuln.json entries."""

    return OsvVulnerability.model_validate(
        {
            "id": "CURL-CVE-2099-0001",
            "aliases": ["CVE-2099-0001"],
            "summary": "made-up flaw",
            "database_specific": {"last_affected": last},
            "affected": [
                {"ranges": [
                    {"type": "SEMVER", "events": [{"introduced": introduced}, {"fixed": "1.1.0"}]},
                    {"type": "GIT", "repo": "https://github.com/curl/curl.git",
                     "events": [{"introduced": "a" * 40}, {"fixed": fix}]},
                ]}
            ],
        }
    )


def test_an_advisory_whose_fix_changed_the_symbols_file_is_noted(versioned: Repo) -> None:
    notes = advisory_notes(
        _symbol("old_name"), repo=versioned.path, tag="curl-1_0_0",
        advisories=[_advisory(versioned.renamed)],
    )

    assert notes is not None and len(notes) == 1
    (note,) = notes
    assert note.kind is HistoryKind.COVERED_BY_ADVISORY
    assert note.advisory_id == "CVE-2099-0001"
    assert note.commits == (versioned.renamed,)
    assert note.argv[:2] == ("git", "diff-tree") and note.argv[-1] == versioned.renamed


def test_the_affected_range_ends_at_last_affected_not_at_a_fixed_version(
    versioned: Repo,
) -> None:
    # 1.0.0 is below the "fixed" 1.1.0 but after last_affected: not covered.
    advisory = _advisory(versioned.renamed, last="0.9.5")
    notes = advisory_notes(
        _symbol("old_name"), repo=versioned.path, tag="curl-1_0_0", advisories=[advisory]
    )
    assert notes == ()
    # And before the first introduced version: not covered either.
    advisory = _advisory(versioned.renamed, introduced="1.0.1", last="1.2.0")
    notes = advisory_notes(
        _symbol("old_name"), repo=versioned.path, tag="curl-1_0_0", advisories=[advisory]
    )
    assert notes == ()


def test_a_fix_in_another_file_or_not_in_the_repo_links_nothing(versioned: Repo) -> None:
    claim = FileLineClaim(claim_id="c1", statement="bug", path="lib/other.c", line_start=1)
    assert advisory_notes(
        claim, repo=versioned.path, tag="curl-1_0_0", advisories=[_advisory(versioned.renamed)]
    ) == ()
    assert advisory_notes(
        _symbol("old_name"), repo=versioned.path, tag="curl-1_0_0",
        advisories=[_advisory("1" * 40)],
    ) == ()


def test_a_tag_without_a_version_is_cant_tell_not_unaffected(versioned: Repo) -> None:
    run_git(["tag", "snapshot", versioned.added], repo=versioned.path)
    assert advisory_notes(
        _symbol("old_name"), repo=versioned.path, tag="snapshot",
        advisories=[_advisory(versioned.renamed)],
    ) is None


def test_advisories_refuse_a_tag_not_in_the_repo(versioned: Repo) -> None:
    with pytest.raises(ValueError, match="not a tag of this repository"):
        advisory_notes(
            _symbol("old_name"), repo=versioned.path, tag="curl-9_9_9",
            advisories=[_advisory(versioned.renamed)],
        )


def test_history_for_gives_the_change_note_then_the_advisory_notes(versioned: Repo) -> None:
    notes = history_for(
        _symbol("old_name"), repo=versioned.path, tag="curl-1_0_0",
        advisories=[_advisory(versioned.renamed)],
    )

    assert [note.kind for note in notes] == [
        HistoryKind.CHANGED_AFTER_VERSION,
        HistoryKind.COVERED_BY_ADVISORY,
    ]


def _commit_all(repo: Path, message: str) -> str:
    run_git(["add", "-A"], repo=repo)
    run_git(
        ["-c", "user.name=Test", "-c", "user.email=test@example.com",
         "commit", "--quiet", "-m", message],
        repo=repo,
    )
    return run_git(["rev-parse", "HEAD"], repo=repo).stdout.strip()


@pytest.mark.parametrize(
    "file_count, linked", [(MAX_SYMBOL_FILES, True), (MAX_SYMBOL_FILES + 1, False)]
)
def test_a_name_in_too_many_files_links_no_advisory(
    tmp_path: Path, file_count: int, linked: bool
) -> None:
    # A name defined in many files (a static helper each file has its own copy
    # of) can't say which file a claim is about, so a fix to one must not link.
    run_git(["init", "--quiet"], repo=tmp_path)
    for index in range(file_count):
        (tmp_path / f"f{index}.c").write_text("static int common_name(void) { return 0; }\n")
    run_git(["tag", "curl-1_0_0", _commit_all(tmp_path, "add")], repo=tmp_path)
    (tmp_path / "f0.c").write_text("static int common_name(void) { return 1; }\n")
    fix = _commit_all(tmp_path, "fix f0.c")

    notes = advisory_notes(
        _symbol("common_name"), repo=tmp_path, tag="curl-1_0_0", advisories=[_advisory(fix)]
    )

    assert notes is not None
    assert len(notes) == (1 if linked else 0)
