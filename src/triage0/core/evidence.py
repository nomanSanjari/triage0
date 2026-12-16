"""Deterministic evidence contracts for triage0.

This module is the constitutional core of the evidence model.  It depends only
on Pydantic -- never on sandboxes, tools, LLMs, or the network -- so that every
other package can import it without pulling in heavyweight dependencies.

The central invariant is the project's zero-false-flag guarantee: a claim may
only be marked ``CONFIRMED`` or ``CONTRADICTED`` when it carries a
:class:`DeterministicProof` sealed from a real tool invocation.  ``CANT_CHECK``
is the only verdict allowed without proof, and is what model judgment alone can
produce.

Commands are recorded as ``argv`` sequences, never as shell strings.  Report
text is attacker-controlled, so interpolating a value into a shell command
would let a fake claim forge a successful tool result.  ``command`` is derived
for display only.
"""

from __future__ import annotations

import re
import shlex
from datetime import datetime, timezone
from enum import StrEnum

from pydantic import Field, computed_field, field_validator, model_validator

from triage0.core._base import EvidenceModel

__all__ = [
    "Argv",
    "CommandResult",
    "DeterministicProof",
    "EvidenceResult",
    "EvidenceStatus",
    "HistoryKind",
    "HistoryNote",
    "MissingEvidence",
]

# A command is a sequence of arguments, never a shell string.  ``str`` is
# deliberately excluded even though it satisfies ``Sequence[str]``: accepting
# one here would reintroduce shell parsing.
Argv = tuple[str, ...] | list[str]

# Git tree object ids are either SHA-1 (40 hex) or SHA-256 (64 hex).
_TREE_HASH_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


class EvidenceStatus(StrEnum):
    """The three verdicts a claim checker may return."""

    CONFIRMED = "CONFIRMED"
    CONTRADICTED = "CONTRADICTED"
    CANT_CHECK = "CANT_CHECK"


class MissingEvidence(StrEnum):
    """Why a ``CANT_CHECK`` checker found nothing: absent at this version.

    This is the hand-off from the checkers to the code investigator, which
    searches git history to tell a renamed or moved item from one that never
    existed.  Use it only for things git history could explain.  An analysis
    limit (e.g. no static call path found) is not "missing": history can't
    explain it, so the investigator would search for nothing.

    The file and line values are the same hand-off: the claimed file, line or
    snippet is not at this version, and history may show where it moved.
    """

    # Set by a checker: the symbol isn't at this version; history not yet searched.
    SYMBOL_ABSENT = "SYMBOL_ABSENT"
    # Set by the code investigator: it existed earlier and history shows the
    # commit where it disappeared (renamed or deleted; git can't tell which
    # without the new name). Still CANT_CHECK: the report may describe older code.
    SYMBOL_REMOVED = "SYMBOL_REMOVED"
    FILE_ABSENT = "FILE_ABSENT"
    LINE_OUT_OF_RANGE = "LINE_OUT_OF_RANGE"
    CONTENT_DIFFERS = "CONTENT_DIFFERS"


class _CommandRecord(EvidenceModel):
    """Fields shared by a raw command result and a sealed proof.

    ``argv`` is the canonical record of the invocation and is executed without
    a shell.  ``command`` is a derived, human-readable rendering for display and
    audit only; it must never be passed back to a shell.
    """

    tool: str = Field(min_length=1)
    argv: tuple[str, ...]
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_ms: int | None = Field(default=None, ge=0)
    timed_out: bool = False
    truncated: bool = False

    @field_validator("tool")
    @classmethod
    def _tool_not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("must not be blank")
        return stripped

    @field_validator("argv", mode="before")
    @classmethod
    def _reject_shell_string(cls, value: object) -> object:
        if isinstance(value, (str, bytes)):
            raise ValueError(
                "argv must be a sequence of arguments, not a shell string"
            )
        return value

    @field_validator("argv")
    @classmethod
    def _validate_argv(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("argv must contain at least one element")
        if not value[0].strip():
            raise ValueError("argv[0] must not be blank")
        if any("\x00" in arg for arg in value):
            raise ValueError("argv must not contain NUL bytes")
        return value

    @computed_field  # type: ignore[prop-decorator]
    @property
    def command(self) -> str:
        """POSIX-quoted display form; never execute this string."""

        return shlex.join(self.argv)

    @model_validator(mode="before")
    @classmethod
    def _discard_supplied_command(cls, data: object) -> object:
        """Re-derive ``command`` from ``argv``; ignore serialized copies."""

        if isinstance(data, dict) and "command" in data:
            return {
                key: value for key, value in data.items() if key != "command"
            }
        return data


class CommandResult(_CommandRecord):
    """Raw output of a sandbox command.

    This is *not* proof.  It records an exploratory invocation; only
    :class:`DeterministicProof` may justify a terminal verdict.
    """


class DeterministicProof(_CommandRecord):
    """Sealed, immutable proof produced by re-running a decisive command.

    A proof is only valid when it records the exact argv, its exit code, and
    the git tree object id of the checkout it ran against.  ``commit`` and
    ``workdir`` are optional context; ``stdout``/``stderr`` are retained for
    human audit.
    """

    git_tree_hash: str
    commit: str | None = None
    workdir: str | None = None
    captured_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    @field_validator("git_tree_hash")
    @classmethod
    def _validate_tree_hash(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not _TREE_HASH_RE.fullmatch(normalized):
            raise ValueError(
                "git_tree_hash must be a full 40- or 64-character hex tree "
                "object id"
            )
        return normalized

    @field_validator("captured_at")
    @classmethod
    def _require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("captured_at must be timezone-aware")
        return value

    @classmethod
    def from_command_result(
        cls,
        result: CommandResult,
        *,
        git_tree_hash: str,
        commit: str | None = None,
        workdir: str | None = None,
    ) -> "DeterministicProof":
        """Promote a raw command result into a sealed proof.

        Callers must supply the tree hash of the checkout the command ran
        against; the proof gate is responsible for re-running the decisive
        argv before calling this.
        """

        return cls(
            tool=result.tool,
            argv=result.argv,
            exit_code=result.exit_code,
            git_tree_hash=git_tree_hash,
            commit=commit,
            workdir=workdir,
            stdout=result.stdout,
            stderr=result.stderr,
            duration_ms=result.duration_ms,
            timed_out=result.timed_out,
            truncated=result.truncated,
        )


class HistoryKind(StrEnum):
    """What the history checker found about the reported version."""

    # Released commits after the reported version touched the claim's code.
    CHANGED_AFTER_VERSION = "CHANGED_AFTER_VERSION"
    # An advisory covers the reported version, and its fix commit changed a
    # file the claim is about.
    COVERED_BY_ADVISORY = "COVERED_BY_ADVISORY"


class HistoryNote(EvidenceModel):
    """Information from git history, attached to a claim's result.

    It is context for the maintainer, never a verdict: "changed in a later
    release" says nothing about whether the claim holds at the reported
    version (rule 1). So it is valid on any status and never changes one.
    Only validated commit ids and the git argv are kept, never commit
    messages, which are free text written by anyone with commit access.
    ``truncated`` means the search hit its cap, so older commits (the ones
    closest to the reported version) may be missing. ``advisory_id`` names
    the advisory on a ``COVERED_BY_ADVISORY`` note, and only there; it is a
    CVE id, because advisory text comes from outside the project.
    """

    kind: HistoryKind
    commits: tuple[str, ...] = Field(min_length=1)
    argv: tuple[str, ...] = Field(min_length=1)
    truncated: bool = False
    advisory_id: str | None = None

    @field_validator("commits")
    @classmethod
    def _full_commit_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        bad = [commit for commit in value if not _TREE_HASH_RE.fullmatch(commit)]
        if bad:
            raise ValueError(f"commits must be full hex commit ids: {bad!r}")
        return value

    @model_validator(mode="after")
    def _advisory_id_only_on_advisory_notes(self) -> "HistoryNote":
        is_advisory = self.kind is HistoryKind.COVERED_BY_ADVISORY
        if is_advisory != (self.advisory_id is not None):
            raise ValueError(
                "advisory_id is required on, and only on, "
                f"{HistoryKind.COVERED_BY_ADVISORY.value}"
            )
        if self.advisory_id is not None and not _CVE_RE.fullmatch(self.advisory_id):
            raise ValueError(f"advisory_id must be a CVE id: {self.advisory_id!r}")
        return self


def _incomplete_proof_modes(proof: DeterministicProof) -> tuple[str, ...]:
    """Return the reasons a proof cannot support a terminal verdict."""

    modes: list[str] = []
    if proof.timed_out:
        modes.append("timed_out")
    if proof.truncated:
        modes.append("truncated")
    return tuple(modes)


class EvidenceResult(EvidenceModel):
    """A verdict for a single claim, backed by deterministic proof.

    ``CONFIRMED`` and ``CONTRADICTED`` both require a populated
    :class:`DeterministicProof` that is conclusive: a proof with ``timed_out``
    or ``truncated`` set cannot support a terminal verdict.  ``CANT_CHECK`` may
    carry a proof for diagnostics but is the only status permitted without one.
    ``missing`` marks a ``CANT_CHECK`` whose checker found nothing at this
    version (see :class:`MissingEvidence`). ``history`` is information only,
    allowed on any status and never a reason for one (see :class:`HistoryNote`).
    """

    status: EvidenceStatus
    proof: DeterministicProof | None = None
    summary: str | None = None
    missing: MissingEvidence | None = None
    history: tuple[HistoryNote, ...] = ()

    @model_validator(mode="after")
    def _missing_only_on_cant_check(self) -> "EvidenceResult":
        # "Not found" means undecided until history is checked, so it can
        # never sit on a final verdict.
        if self.missing is not None and self.status is not EvidenceStatus.CANT_CHECK:
            raise ValueError(
                f"missing={self.missing.value} is only valid on CANT_CHECK, "
                f"not {self.status.value}"
            )
        return self

    @model_validator(mode="after")
    def _terminal_verdicts_require_proof(self) -> "EvidenceResult":
        if self.status is EvidenceStatus.CANT_CHECK:
            return self

        if self.proof is None:
            raise ValueError(
                f"{self.status.value} verdicts require a populated "
                "DeterministicProof (tool argv, exit code, and git tree "
                "hash); use CANT_CHECK when no deterministic evidence is "
                "available"
            )

        incomplete = _incomplete_proof_modes(self.proof)
        if incomplete:
            flags = ", ".join(f"{mode}=True" for mode in incomplete)
            raise ValueError(
                f"{self.status.value} verdicts cannot be sealed from an "
                f"incomplete proof ({flags}); use CANT_CHECK or re-run with "
                "bounded output"
            )
        return self

    @property
    def is_terminal(self) -> bool:
        """Whether the verdict is deterministic (i.e. not ``CANT_CHECK``)."""

        return self.status is not EvidenceStatus.CANT_CHECK

    @classmethod
    def downgrade(
        cls,
        *,
        status: EvidenceStatus,
        proof: DeterministicProof | None = None,
        summary: str | None = None,
    ) -> "EvidenceResult":
        """Build a result, safely downgrading an inconclusive verdict.

        This is the explicit opt-in alternative to validation: callers without
        proof, or with a timed-out/truncated proof, get ``CANT_CHECK`` instead
        of an exception.
        """

        if status is EvidenceStatus.CANT_CHECK:
            return cls(status=status, proof=proof, summary=summary)

        if proof is None:
            note = (
                "downgraded to CANT_CHECK: no DeterministicProof was supplied"
            )
            merged = f"{summary}; {note}" if summary else note
            return cls(
                status=EvidenceStatus.CANT_CHECK,
                proof=None,
                summary=merged,
            )

        incomplete = _incomplete_proof_modes(proof)
        if incomplete:
            reason = " and ".join(
                mode.replace("_", " ") for mode in incomplete
            )
            note = f"downgraded to CANT_CHECK: proof was {reason}"
            merged = f"{summary}; {note}" if summary else note
            return cls(
                status=EvidenceStatus.CANT_CHECK,
                proof=proof,
                summary=merged,
            )

        return cls(status=status, proof=proof, summary=summary)
