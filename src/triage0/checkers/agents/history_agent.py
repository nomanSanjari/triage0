"""What changed after the reported version, from git history (task 3.2a).

A report describes the code at one release. If later releases changed the
same symbol or file, the maintainer should know: the bug may already be fixed,
or the report may describe code that no longer looks like that. This is
information only. "Changed later" never makes a claim false at the reported
version (rule 1), so the result is a :class:`HistoryNote`, not a verdict.

Plain deterministic code, no LLM. The reported tag comes from report text, so
it must be one of the repository's own tags before git sees it (rule 2).
"""

from __future__ import annotations

from pathlib import Path

from triage0.checkers.tools.git_history import (
    MAX_COMMITS,
    path_changes_after,
    path_changes_after_argv,
    symbol_changes_after,
    symbol_changes_after_argv,
)
from triage0.checkers.tools.git_tools import list_tags, run_git
from triage0.core.evidence import HistoryKind, HistoryNote
from triage0.core.models import AnyClaim, FileLineClaim, SymbolClaim

__all__ = ["changes_after"]


def changes_after(claim: AnyClaim, *, repo: Path, tag: str) -> HistoryNote | None:
    """Released commits after ``tag`` that touched the claim's symbol or file.

    None when the claim names neither (other claim kinds) or nothing released
    after the tag touched it. A tag that isn't in the repository raises
    ``ValueError`` before any history is searched, and so does a symbol or
    path that may not be given to git. Git failures and timeouts propagate;
    the caller keeps the claim's result unchanged.
    """

    if not isinstance(claim, (SymbolClaim, FileLineClaim)):
        return None
    commit = _tag_commit(repo, tag)
    if isinstance(claim, SymbolClaim):
        commits = symbol_changes_after(repo, commit, claim.symbol)
        argv = symbol_changes_after_argv(claim.symbol, commit)
    else:
        commits = path_changes_after(repo, commit, claim.path)
        argv = path_changes_after_argv(claim.path, commit)
    if not commits:
        return None
    return HistoryNote(
        kind=HistoryKind.CHANGED_AFTER_VERSION,
        commits=commits,
        argv=("git", *argv),
        truncated=len(commits) >= MAX_COMMITS,
    )


def _tag_commit(repo: Path, tag: str) -> str:
    """The full commit id of ``tag``, which must be one of the repo's own tags."""

    if tag not in list_tags(repo):
        raise ValueError(f"not a tag of this repository: {tag!r}")
    # refs/tags/ keeps a tag from being read as a branch or an option.
    return run_git(
        ["rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}"], repo=repo
    ).stdout.strip()
