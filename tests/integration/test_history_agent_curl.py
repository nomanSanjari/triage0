"""The history checker on real curl (3.2a). Needs internet:
TRIAGE0_NETWORK_TESTS=1 (clones curl, about 140 MB).

Facts checked against the real repository first: ``Curl_dyn_add`` was
renamed in 255aac56f9, first released in 8.14.0; ``curlx_dyn_add`` changed
more than 50 times after 8.13.0.
"""

from __future__ import annotations

import os

import pytest

from triage0.checkers.agents.history_agent import changes_after
from triage0.core.models import SymbolClaim
from triage0.storage.repo_cache import RepoCache

pytestmark = pytest.mark.skipif(
    os.environ.get("TRIAGE0_NETWORK_TESTS") != "1",
    reason="set TRIAGE0_NETWORK_TESTS=1 (clones curl)",
)

URL = "https://github.com/curl/curl"
RENAME_COMMIT = "255aac56f9773d7c138816bfe0390293f7da33a5"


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
