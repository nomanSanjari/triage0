"""Search a repository's git history (roadmap task 2.4b).

These run on the host against the cached bare repo, through the hardened
``run_git``: git can't run inside the sandbox (the worktree's ``.git`` points
at a host path), and reading history executes no repository code.

Symbol names and paths come from bug reports, so they are attacker-controlled.
Each is checked here, once, before it can reach git, and then travels as a
single argument that can't be read as an option (rule 2). A value that fails
the check raises ``ValueError`` and git is never called.

Every query asks git for almost nothing back (one commit id, a yes/no, or a
range of at most ``MAX_RANGE_LINES`` lines), so a huge history can't flood the
caller; the timeout stops one that is merely slow. A git failure or timeout
propagates (``CalledProcessError`` / ``TimeoutExpired``): callers turn it
into ``CANT_CHECK``, never into a verdict.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path, PurePosixPath

from triage0.checkers.tools.git_tools import run_git

__all__ = [
    "HISTORY_TIMEOUT_SECONDS",
    "MAX_COMMITS",
    "MAX_RANGE_LINES",
    "blame_lines",
    "changed_paths",
    "changed_paths_argv",
    "definition_files",
    "last_change",
    "last_change_argv",
    "line_history",
    "parents",
    "path_changes_after",
    "path_in_tree",
    "symbol_changes_after",
    "symbol_in_tree",
    "tree_hash",
]

# Walking all of curl's history takes seconds on a laptop; this leaves room
# for a slower machine without letting a run hang.
HISTORY_TIMEOUT_SECONDS = 120.0
MAX_RANGE_LINES = 200
MAX_COMMITS = 50

# A C identifier: no spaces, quotes, shell characters or leading "-".
_SYMBOL_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Full object ids only (what git itself prints), never a branch name or an
# abbreviation that could be read as something else.
_COMMIT_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_BLAME_HUNK_RE = re.compile(r"([0-9a-f]{40}|[0-9a-f]{64}) \d+ (\d+) (\d+)")


def _check_symbol(symbol: str) -> str:
    if not _SYMBOL_RE.fullmatch(symbol):
        raise ValueError(f"not a C identifier: {symbol!r}")
    return symbol


def _check_commit(commit: str) -> str:
    if not _COMMIT_RE.fullmatch(commit):
        raise ValueError(f"not a full commit id: {commit!r}")
    return commit


def _check_path(path: str) -> str:
    """A path inside the repository: relative, no ``..``, no leading ``-``."""

    parts = PurePosixPath(path).parts
    if (
        not path
        or path.startswith(("/", "-"))
        or ".." in parts
        or any(ch in path for ch in "\0\n")
    ):
        raise ValueError(f"not a safe repository path: {path!r}")
    return path


def _check_range(start: int, end: int) -> None:
    if start < 1 or end < start or end - start + 1 > MAX_RANGE_LINES:
        raise ValueError(
            f"line range must be 1-based, ordered, and at most "
            f"{MAX_RANGE_LINES} lines: {start}-{end}"
        )


def symbol_in_tree(repo: Path, commit: str, symbol: str) -> bool:
    """Whether ``symbol`` appears, as a whole word, in any file at ``commit``."""

    try:
        run_git(
            ["grep", "-q", "-w", "-F", "-e", _check_symbol(symbol), _check_commit(commit)],
            repo=repo,
        )
    except subprocess.CalledProcessError as error:
        if error.returncode != 1:  # 1 means "no match"; anything else is a real error
            raise
        return False
    return True


def last_change_argv(symbol: str, commit: str | None = None) -> tuple[str, ...]:
    """The git arguments ``last_change`` runs.

    One place builds them, so a proof can record exactly what was run instead
    of a copy that could drift from it.
    """

    rev = "--all" if commit is None else _check_commit(commit)
    return ("log", f"-S{_check_symbol(symbol)}", "--format=%H", "--max-count=1", rev)


def last_change(repo: Path, symbol: str, commit: str | None = None) -> str | None:
    """The newest commit that added or removed ``symbol``, or None if none did.

    ``commit`` limits the search to history up to it; None searches every
    ref. Searching more can only find more, so None can only make a "never
    existed" conclusion rarer, never wrong.

    This is ``git log -S``, a plain *text* match, because the whole-word
    (regex) version is far too slow: over 120 s on curl against about 8 s. So
    ``curlx_dyn_ad`` matches ``curlx_dyn_add`` and a hit doesn't prove the
    name was ever a whole word. None does prove it never appeared at all; a
    caller that needs the commit where a word disappeared checks the hit with
    ``symbol_in_tree`` on the commit and its ``parents``.
    """

    output = run_git(
        list(last_change_argv(symbol, commit)),
        repo=repo,
        timeout=HISTORY_TIMEOUT_SECONDS,
    ).stdout.strip()
    return output or None


def symbol_changes_after_argv(symbol: str, commit: str) -> tuple[str, ...]:
    """The git arguments ``symbol_changes_after`` runs (see ``last_change_argv``)."""

    return (
        "log",
        f"-S{_check_symbol(symbol)}",
        "--format=%H",
        f"--max-count={MAX_COMMITS}",
        "--tags",
        "--not",
        _check_commit(commit),
    )


def symbol_changes_after(repo: Path, commit: str, symbol: str) -> tuple[str, ...]:
    """Released commits after ``commit`` that added or removed ``symbol``, newest first.

    "Released" means reachable from a tag: the cache only refreshes tags after
    its first clone, so ``HEAD`` can be stale, and a fix that shipped in a
    later release is still reachable from that release's tag. ``commit`` must
    be a full commit id (resolve the reported tag first), never a tag name.

    An empty result means no released commit touched the name; it does not
    mean the code never changed. Two limits a caller must not hide:
    ``-S`` is a plain text match, so a hit says "this text changed here", not
    "this was the fix"; and the ``MAX_COMMITS`` cap keeps the *newest*
    commits, so the ones closest to the reported version can be dropped.
    """

    output = run_git(
        list(symbol_changes_after_argv(symbol, commit)),
        repo=repo,
        timeout=HISTORY_TIMEOUT_SECONDS,
    ).stdout
    return tuple(output.split())


def changed_paths_argv(commit: str) -> tuple[str, ...]:
    """The git arguments ``changed_paths`` runs (see ``last_change_argv``)."""

    # -z: names come back exactly as stored, not quoted for display.
    return ("diff-tree", "--no-commit-id", "--name-only", "-r", "-z", "--root",
            _check_commit(commit))


def changed_paths(repo: Path, commit: str) -> frozenset[str]:
    """The files ``commit`` changed, compared with its parent.

    A merge commit gives nothing: git has no single parent to compare with.
    """

    output = run_git(list(changed_paths_argv(commit)), repo=repo).stdout
    return frozenset(path for path in output.split("\0") if path)


def definition_files(repo: Path, commit: str, symbol: str) -> frozenset[str]:
    """The files that look like they define ``symbol`` at ``commit``.

    A name used everywhere (a public function appears in docs, examples and
    tests) says nothing about which file a claim is about; the file that
    defines it does. This reads C layout, not C: a function definition is a
    line in a ``.c`` file that starts at column 0 and contains ``symbol(``
    with no ``;`` after it unless a ``{`` comes first (otherwise it is a
    declaration), which also covers the style that puts the name on its own
    line; a macro is ``#define symbol`` in a ``.c``
    or ``.h`` file. Structs, typedefs and functions defined in headers are
    not found. Good enough for a note, never for a verdict.
    """

    name = _check_symbol(symbol)  # only [A-Za-z0-9_], so safe inside a regex
    # git's -E has no \b, so word boundaries are spelled out.
    # After "name(": no ";" at all, or a "{" before the first one (a body on
    # the same line). "int f(void);" is a declaration and fails both.
    function = (
        rf"^([A-Za-z_][^;]*[^A-Za-z0-9_;])?{name}[[:space:]]*\(([^;{{]*|[^;{{]*\{{.*)$"
    )
    macro = rf"^#[[:space:]]*define[[:space:]]+{name}([^A-Za-z0-9_]|$)"
    return _grep_files(repo, commit, function, ("*.c",)) | _grep_files(
        repo, commit, macro, ("*.c", "*.h")
    )


def _grep_files(
    repo: Path, commit: str, pattern: str, globs: tuple[str, ...]
) -> frozenset[str]:
    checked = _check_commit(commit)
    try:
        output = run_git(
            ["grep", "-l", "-z", "-E", "-e", pattern, checked, "--", *globs],
            repo=repo,
        ).stdout
    except subprocess.CalledProcessError as error:
        if error.returncode != 1:  # 1 means "no match"
            raise
        return frozenset()
    prefix = f"{checked}:"
    return frozenset(name.removeprefix(prefix) for name in output.split("\0") if name)


def path_changes_after_argv(path: str, commit: str) -> tuple[str, ...]:
    """The git arguments ``path_changes_after`` runs (see ``last_change_argv``)."""

    return (
        "log",
        "--format=%H",
        f"--max-count={MAX_COMMITS}",
        "--tags",
        "--not",
        _check_commit(commit),
        "--",
        _check_path(path),
    )


def path_changes_after(repo: Path, commit: str, path: str) -> tuple[str, ...]:
    """Released commits after ``commit`` that changed ``path``, newest first.

    Same rules as ``symbol_changes_after``: released means reachable from a
    tag, ``commit`` is a full id, empty means "nothing released touched this
    path", and the ``MAX_COMMITS`` cap drops the oldest. Renames are not
    followed (``--follow`` takes one path and is slow), so a file moved after
    the reported version shows only the commit that moved it away.
    """

    output = run_git(
        list(path_changes_after_argv(path, commit)),
        repo=repo,
        timeout=HISTORY_TIMEOUT_SECONDS,
    ).stdout
    return tuple(output.split())


def path_in_tree(repo: Path, commit: str, path: str) -> bool:
    """Whether ``path`` is a file at ``commit`` (a directory doesn't count)."""

    # One tree entry at most, so the output is a single line.
    entry = run_git(
        ["ls-tree", _check_commit(commit), "--", _check_path(path)], repo=repo
    ).stdout.split()
    return len(entry) >= 2 and entry[1] == "blob"


def tree_hash(repo: Path, commit: str) -> str:
    """The git tree id of ``commit``, which a proof records."""

    return run_git(
        ["rev-parse", "--verify", f"{_check_commit(commit)}^{{tree}}"], repo=repo
    ).stdout.strip()


def parents(repo: Path, commit: str) -> tuple[str, ...]:
    """The parent commits of ``commit`` (none for the first commit)."""

    # One line: the commit, then its parents.
    line = run_git(
        ["rev-list", "--parents", "--max-count=1", _check_commit(commit)], repo=repo
    ).stdout.split()
    return tuple(line[1:])


def line_history(repo: Path, commit: str, path: str, start: int, end: int) -> list[str]:
    """Commits up to ``commit`` that changed lines ``start``-``end``, newest first.

    This is ``git log -L``, which follows the lines through edits; at most
    ``MAX_COMMITS`` come back.
    """

    _check_range(start, end)
    output = run_git(
        [
            "log",
            f"-L{start},{end}:{_check_path(path)}",
            "--format=%H",
            "--no-patch",
            f"--max-count={MAX_COMMITS}",
            _check_commit(commit),
        ],
        repo=repo,
        timeout=HISTORY_TIMEOUT_SECONDS,
    ).stdout
    return output.split()


def blame_lines(repo: Path, commit: str, path: str, start: int, end: int) -> dict[int, str]:
    """For each line ``start``-``end`` of ``path`` at ``commit``, the commit that last wrote it.

    ``--incremental`` reports who wrote each block of lines without repeating
    the lines' text, so a minified file with huge lines can't flood the output.
    """

    _check_range(start, end)
    output = run_git(
        [
            "blame",
            "--incremental",
            f"-L{start},{end}",
            _check_commit(commit),
            "--",
            _check_path(path),
        ],
        repo=repo,
        timeout=HISTORY_TIMEOUT_SECONDS,
    ).stdout
    blamed: dict[int, str] = {}
    for line in output.splitlines():
        hunk = _BLAME_HUNK_RE.fullmatch(line)
        if hunk:
            first, count = int(hunk.group(2)), int(hunk.group(3))
            blamed.update({first + offset: hunk.group(1) for offset in range(count)})
    return blamed
