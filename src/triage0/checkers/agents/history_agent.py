"""What changed after the reported version, from git history (task 3.2a).

A report describes the code at one release. If later releases changed the
same symbol or file, the maintainer should know: the bug may already be fixed,
or the report may describe code that no longer looks like that. This is
information only. "Changed later" never makes a claim false at the reported
version (rule 1), so the result is a :class:`HistoryNote`, not a verdict.

It also finds published advisories (3.2b) that cover the reported version
and whose fix commit changed a file the claim is about: for a symbol, the
file that defines it. The link is by file, not by name: a fix usually edits
the inside of a function without adding or removing its name, which a name
search (``git log -S``) can't see.

Plain deterministic code, no LLM. The reported tag comes from report text, so
it must be one of the repository's own tags before git sees it (rule 2).
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterable, Sequence
from pathlib import Path

from triage0.checkers.tools.git_history import (
    MAX_COMMITS,
    changed_paths,
    changed_paths_argv,
    definition_files,
    path_changes_after,
    path_changes_after_argv,
    symbol_changes_after,
    symbol_changes_after_argv,
)
from triage0.checkers.tools.git_tools import Version, list_tags, run_git, tag_version
from triage0.core.evidence import HistoryKind, HistoryNote
from triage0.core.models import AnyClaim, FileLineClaim, SymbolClaim
from triage0.storage.indexers.osv_advisories import (
    OsvError,
    OsvVulnerability,
    cve_id,
    fix_commits,
    semver_ranges,
)

__all__ = ["MAX_SYMBOL_FILES", "advisory_notes", "changes_after", "history_for"]

# A name defined in more files than this (say, a static helper every file
# has its own copy of) can't say which file a claim is about: it links nothing.
MAX_SYMBOL_FILES = 5


def history_for(
    claim: AnyClaim, *, repo: Path, tag: str, advisories: Sequence[OsvVulnerability]
) -> tuple[HistoryNote, ...]:
    """Every history note for ``claim``: what changed after ``tag``, then advisories.

    The router's ``add_history`` (bind ``repo``, ``tag`` and ``advisories``
    with ``functools.partial``). An advisory "can't tell" adds no note: there
    is nothing to show, and no note never means "not affected". Errors
    propagate; the router keeps the result and says the search failed.
    """

    changed = changes_after(claim, repo=repo, tag=tag)
    covered = advisory_notes(claim, repo=repo, tag=tag, advisories=advisories)
    return ((changed,) if changed else ()) + (covered or ())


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


def advisory_notes(
    claim: AnyClaim, *, repo: Path, tag: str, advisories: Iterable[OsvVulnerability]
) -> tuple[HistoryNote, ...] | None:
    """Advisories covering ``tag`` whose fix commit changed the claim's files.

    One note per matching fix commit. ``()`` means no advisory matched; None
    means "can't tell", because the tag names no version to compare. Neither
    ever says the version is "not affected". An unknown tag raises
    ``ValueError`` before git runs.

    An advisory covers a version from its first ``introduced`` version up to
    ``database_specific.last_affected``, never a ``fixed`` version (curl's
    advisories have several fixed versions when fixes were backported). This
    can include a version that a backport fixed; acceptable for a note that
    never changes a verdict. Advisories with an unreadable version, no CVE id
    or no fix commit in this repository are skipped.
    """

    commit = _tag_commit(repo, tag)
    version = tag_version(tag)
    if version is None:
        return None
    files = _claim_files(claim, repo, commit)
    if not files:
        return ()
    notes: list[HistoryNote] = []
    for advisory in advisories:
        if not _covers(advisory, version):
            continue
        try:
            advisory_id = cve_id(advisory)
        except OsvError:
            continue
        for fix in fix_commits(advisory):
            if _changes_any(repo, fix, files):
                notes.append(
                    HistoryNote(
                        kind=HistoryKind.COVERED_BY_ADVISORY,
                        commits=(fix,),
                        argv=("git", *changed_paths_argv(fix)),
                        advisory_id=advisory_id,
                    )
                )
    return tuple(notes)


def _claim_files(claim: AnyClaim, repo: Path, commit: str) -> frozenset[str]:
    if isinstance(claim, FileLineClaim):
        return frozenset({claim.path})
    if isinstance(claim, SymbolClaim):
        files = definition_files(repo, commit, claim.symbol)
        return files if len(files) <= MAX_SYMBOL_FILES else frozenset()
    return frozenset()


def _covers(advisory: OsvVulnerability, version: Version) -> bool:
    last = tag_version(advisory.database_specific.last_affected)
    starts = [
        (0,) if introduced in (None, "0") else tag_version(introduced)
        for introduced, _ in semver_ranges(advisory)
    ]
    if last is None or not starts or None in starts:
        return False  # unreadable: skipped, which is "no note", not "not affected"
    first = min(start for start in starts if start is not None)
    return first <= version <= last


def _changes_any(repo: Path, fix: str, files: frozenset[str]) -> bool:
    try:
        return bool(changed_paths(repo, fix) & files)
    except subprocess.CalledProcessError:  # the fix commit isn't in this repo
        return False
