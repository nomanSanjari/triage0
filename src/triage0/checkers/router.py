"""Send each claim in a plan to the checker that handles it (roadmap task 2.4a).

The router only dispatches and attaches results. It never creates a verdict:
``CONFIRMED`` and ``CONTRADICTED`` can only come from a checker or the code
investigator, each with its own proof, so the router can't turn a "can't
check" into one (rule 1). History notes (3.2c) are attached next to the
result and never change its status. One bad claim never stops the others, and
every claim leaves with a result.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from triage0.core.evidence import EvidenceResult, EvidenceStatus, HistoryNote
from triage0.core.interfaces import BaseClaimChecker, SandboxSession
from triage0.core.models import AnyClaim, VerificationPlan

__all__ = ["route"]

# Called with a claim and the checker's "not found" result; returns the final one.
Investigator = Callable[[AnyClaim, EvidenceResult], EvidenceResult]
# Called with a routed claim; returns history notes for it (information only).
Historian = Callable[[AnyClaim], tuple[HistoryNote, ...]]


def route(
    plan: VerificationPlan,
    checkers: Sequence[BaseClaimChecker],
    session: SandboxSession,
    investigate: Investigator,
    add_history: Historian,
) -> VerificationPlan:
    """Return ``plan`` with a result on every claim.

    A claim that already has a result (the skeptic marked it too vague) is
    left alone. Otherwise the first checker whose ``supports`` accepts it runs
    it, a result carrying the not-found signal (``missing``) goes to
    ``investigate``, and ``add_history``'s notes are attached to the result.
    """

    claims = tuple(
        claim
        if claim.result is not None
        else claim.with_result(
            _with_history(claim, _route_claim(claim, checkers, session, investigate), add_history)
        )
        for claim in plan.claims
    )
    return plan.model_copy(update={"claims": claims})


def _route_claim(
    claim: AnyClaim,
    checkers: Sequence[BaseClaimChecker],
    session: SandboxSession,
    investigate: Investigator,
) -> EvidenceResult:
    try:
        checker = next((c for c in checkers if c.supports(claim)), None)
        if checker is None:
            return _cant_check(f"no checker for {claim.kind} claims")
        result = checker.check(claim, session)
    except Exception as error:  # isolate one claim's failure from the rest
        # Only the type: the message can echo report text (untrusted).
        return _cant_check(f"checker failed: {type(error).__name__}")

    if result.missing is not None:
        try:
            result = investigate(claim, result)
        except Exception as error:
            # The checker's own CANT_CHECK stands, with a note so the failed
            # search isn't invisible (type only, as above).
            note = f"investigation failed: {type(error).__name__}"
            summary = f"{result.summary}; {note}" if result.summary else note
            result = result.model_copy(update={"summary": summary})
    return result


def _with_history(
    claim: AnyClaim, result: EvidenceResult, add_history: Historian
) -> EvidenceResult:
    """Attach history notes; only ``history`` changes, never the status."""

    try:
        notes = add_history(claim)
    except Exception as error:  # history is extra; the result stands without it
        note = f"history search failed: {type(error).__name__}"
        summary = f"{result.summary}; {note}" if result.summary else note
        return result.model_copy(update={"summary": summary})
    return result.model_copy(update={"history": result.history + notes})


def _cant_check(summary: str) -> EvidenceResult:
    return EvidenceResult(status=EvidenceStatus.CANT_CHECK, summary=summary)
