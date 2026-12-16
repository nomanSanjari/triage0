"""The history checker on real curl (3.2a). Needs internet:
TRIAGE0_NETWORK_TESTS=1 (clones curl, about 140 MB).

Facts checked against the real repository first: ``Curl_dyn_add`` was
renamed in 255aac56f9, first released in 8.14.0; ``curlx_dyn_add`` changed
more than 50 times after 8.13.0; ``curl_mime_free`` is defined only in
lib/mime.c at 8.22.0, which d7546809d5 (the CVE-2026-92391 fix) changed.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.golden_fixtures import load_all
from triage0.checkers.agents.history_agent import changes_after, history_for
from triage0.core.models import SymbolClaim
from triage0.storage.indexers.osv_advisories import OsvVulnerability
from triage0.storage.repo_cache import RepoCache

pytestmark = pytest.mark.skipif(
    os.environ.get("TRIAGE0_NETWORK_TESTS") != "1",
    reason="set TRIAGE0_NETWORK_TESTS=1 (clones curl)",
)

URL = "https://github.com/curl/curl"
RENAME_COMMIT = "255aac56f9773d7c138816bfe0390293f7da33a5"
# The fix for CVE-2026-92391, named in the golden fixture and in the advisory.
FIX_COMMIT = "d7546809d5bd548b69ec49fca26565c8f6f0d344"
DATASETS = Path(__file__).resolve().parents[2] / "datasets" / "curl_cves_239"


def _symbol(name: str) -> SymbolClaim:
    return SymbolClaim(claim_id="c1", statement=f"{name} exists", symbol=name)


def test_the_rename_after_8_13_0_is_noted_and_a_busy_name_is_marked_truncated(
    repos: RepoCache,
) -> None:
    repo = repos.ensure_clone(URL)

    renamed = changes_after(_symbol("Curl_dyn_add"), repo=repo, tag="curl-8_13_0")
    assert renamed is not None
    assert RENAME_COMMIT in renamed.commits
    assert renamed.truncated is False
    assert changes_after(_symbol("Curl_dyn_add"), repo=repo, tag="curl-8_14_0") is None

    busy = changes_after(_symbol("curlx_dyn_add"), repo=repo, tag="curl-8_13_0")
    assert busy is not None
    assert busy.truncated is True


def test_the_real_cve_golden_case_points_at_its_real_fix_and_advisory(
    repos: RepoCache,
) -> None:
    # #49's "Done when": history explains this case with the real commit and
    # advisory, and the notes leave every expected status alone (the router
    # test with the real history_for covers that).
    case = next(case for case in load_all() if case.case_id == "real_cve_2026_92391")
    assert case.tag is not None
    repo = repos.ensure_clone(case.repo_url)
    record = json.loads((DATASETS / "CVE-2026-92391.json").read_text())["provenance"]["osv"]
    advisory = OsvVulnerability.model_validate(
        {
            "id": record["id"],
            "aliases": record["aliases"],
            "summary": record["summary"],
            "database_specific": {"last_affected": record["last_affected"]},
            "affected": [{"ranges": record["ranges"]}],
        }
    )
    claim = next(e.claim for e in case.expected_claims if e.claim.kind == "symbol")

    changed, covered = history_for(claim, repo=repo, tag=case.tag, advisories=[advisory])

    assert FIX_COMMIT in changed.commits  # "mime: do curl_mime_free() non-recursively"
    assert covered.advisory_id == "CVE-2026-92391"
    assert covered.commits == (FIX_COMMIT,)
