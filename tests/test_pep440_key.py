"""PEP 440 order for PyPI ranges: depquiet's semver order got pre-releases wrong."""

from __future__ import annotations

import pytest

from depquiet.corrections import github_covers
from depquiet.rangecheck_locks import covered, pep440_key, version_key, vkey

ASCENDING = [
    "0.1",
    "1.0.dev5",
    "1.0a1",
    "1.0a2.dev1",
    "1.0a2",
    "1.0b1",
    "1.0rc1",
    "1.0",
    "1.0.post1",
    "1.1",
    "1!0.1",
]


def test_order_follows_pep_440() -> None:
    keys = [pep440_key(v) for v in ASCENDING]
    assert keys == sorted(keys)  # type: ignore[type-var]
    assert len(set(keys)) == len(keys)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("2.0.0-beta.23", "2.0.0b23"),
        ("1.0", "1.0.0"),
        ("1.0-1", "1.0.post1"),
        ("1.0.ALPHA1", "1.0a1"),
        ("1.0c1", "1.0rc1"),
        ("1.0+cpu", "1.0"),
        ("v1.2", "1.2"),
    ],
)
def test_spellings_of_one_version_are_equal(a: str, b: str) -> None:
    assert pep440_key(a) == pep440_key(b)


def test_semver_order_got_these_wrong() -> None:
    # Why PyPI needs its own key: vkey puts a dev release after an alpha, and
    # tells "beta" from "b".
    assert vkey("1.0.dev5") > vkey("1.0a1")  # type: ignore[operator]
    assert pep440_key("1.0.dev5") < pep440_key("1.0a1")  # type: ignore[operator]
    assert vkey("2.0.0-beta.23") != vkey("2.0.0b23")


def test_unparseable_is_none() -> None:
    assert pep440_key("not a version") is None
    assert pep440_key("0") == pep440_key("") == (-1,)


def _entry(eco: str, introduced: str, fixed: str) -> dict:
    return {
        "package": {"ecosystem": eco, "name": "pkg"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": introduced}, {"fixed": fixed}]}],
    }


def test_pypi_range_with_semver_spelling_covers_pep_440_releases() -> None:
    # GHSA-62mm-xwmv-crhg (khoj) writes 2.0.0-beta.23 to 2.0.0-beta.25; PyPI has 2.0.0b24.
    entry = _entry("PyPI", "2.0.0-beta.23", "2.0.0-beta.25")
    assert covered([entry], "2.0.0b24")
    assert covered([entry], "2.0.0b25.dev3")
    assert not covered([entry], "2.0.0b25")
    assert github_covers([entry], "2.0.0b24")


def test_other_ecosystems_keep_semver_order() -> None:
    assert version_key("1.0.0-beta.2", "npm") == vkey("1.0.0-beta.2")
    entry = _entry("npm", "1.0.0-beta.1", "1.0.0")
    assert covered([entry], "1.0.0-beta.2")
    assert not covered([entry], "1.0.0")
