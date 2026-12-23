"""corrections/registry_names.py: advisories whose package or versions miss the registry.

The cases are the advisories found on December 16, 2026, with each registry's real
versions (trimmed) and links.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import registry_names as rn


def _entry(name: str, eco: str, *events: dict, bound: str = "") -> dict:
    entry = {
        "package": {"ecosystem": eco, "name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": list(events)}],
    }
    if bound:
        entry["database_specific"] = {"last_known_affected_version_range": bound}
    return entry


def _adv(*urls: str) -> dict:
    return {"id": "GHSA-test", "references": [{"url": u} for u in urls]}


def test_a_fixed_version_above_every_release_flags_every_release() -> None:
    # GHSA-ffp3-3562-8cv3: praisonaiagents "fixed in 4.5.128", a praisonai version.
    entry = _entry("praisonaiagents", "PyPI", {"introduced": "0"}, {"fixed": "4.5.128"})
    versions = {"1.5.127", "1.5.128", "1.6.164", "1.9.2"}
    kinds = rn.judge(_adv("https://github.com/MervinPraison/PraisonAI"), entry, versions, set())
    assert kinds == ["every_release"]


def test_a_range_above_every_release_flags_none() -> None:
    # GHSA-6mcc-q3mg-3qg6: llama-index's 0.12.x numbers for a package at 0.3.x.
    entry = _entry(
        "llama-index-vector-stores-duckdb", "PyPI", {"introduced": "0.12.19"}, {"fixed": "0.12.21"}
    )
    kinds = rn.judge(_adv(), entry, {"0.1.0", "0.3.0", "0.3.1", "0.8.0"}, set())
    assert kinds == ["no_release"]


def test_releases_all_newer_than_the_fix_are_not_a_finding() -> None:
    # kubectl-mcp-server reached PyPI at 1.12.0, after the fix in 1.2.0: right as is.
    entry = _entry("kubectl-mcp-server", "PyPI", {"introduced": "0"}, {"fixed": "1.2.0"})
    assert rn.judge(_adv(), entry, {"1.12.0", "1.19.0", "2.0.0"}, set()) == []


def test_a_package_from_another_repository_is_another_project() -> None:
    # GHSA-gqch-g4w5-7qcw: npm mlflow is a Node.js client from Yuhsak/mlflow.
    entry = _entry("mlflow", "npm", {"introduced": "0"}, {"fixed": "3.15.0"})
    advisory = _adv(
        "https://github.com/mlflow/mlflow/security/advisories/GHSA-gqch-g4w5-7qcw",
        "https://github.com/mlflow/mlflow/pull/24293",
    )
    kinds = rn.judge(advisory, entry, {"2.0.6", "2.0.7"}, {"yuhsak/mlflow"})
    assert kinds == ["every_release", "other_project"]


def test_the_same_repository_is_not_another_project() -> None:
    entry = _entry("mlflow", "PyPI", {"introduced": "0"}, {"fixed": "3.15.0"})
    advisory = _adv("https://github.com/mlflow/mlflow/pull/24293")
    assert rn.judge(advisory, entry, {"3.14.0", "3.15.0"}, {"mlflow/mlflow"}) == []


def _lookup(**registries: tuple[set[str], set[str]]):
    names = {"pypi": "PyPI", "npm": "npm", "crates": "crates.io", "gems": "RubyGems"}
    have = {names[k]: v for k, v in registries.items()}
    return lambda ecosystem, name: have.get(ecosystem)


BROWSER_USE = {"browser-use/browser-use"}


def _browser_use(ecosystem: str = "npm") -> tuple[dict, dict]:
    entry = _entry("browser-use", ecosystem, {"introduced": "0.6.0rc1"}, {"fixed": "1.0.0"})
    advisory = _adv("https://github.com/browser-use/browser-use/pull/6314")
    return {**advisory, "affected": [entry]}, entry


def test_versions_only_another_registry_has_are_a_finding() -> None:
    # GHSA-4vv7-w5fq-6r65: sent as PyPI, published as npm, whose package is a TypeScript port.
    advisory, entry = _browser_use()
    lookup = _lookup(pypi=({"0.6.0rc1", "0.13.14", "1.0.0"}, BROWSER_USE))
    assert rn.other_registry(advisory, entry, {"0.6.0", "0.9.0"}, lookup) == ["PyPI"]
    # A name its own registry does not have at all: PyPI has no dompurify.
    assert rn.other_registry(advisory, entry, set(), lookup) == ["PyPI"]


@pytest.mark.parametrize(
    ("own", "pypi"),
    [
        ({"0.6.0-rc1", "0.9.0"}, ({"0.6.0rc1", "1.0.0"}, BROWSER_USE)),  # one version is here
        ({"0.9.0"}, ({"1.0.0"}, BROWSER_USE)),  # the other registry lacks one
        ({"0.9.0"}, ({"0.6.0rc1", "1.0.0"}, {"someone/else"})),  # another project
    ],
)
def test_a_partial_or_unrelated_match_is_not_a_finding(own: set, pypi: tuple) -> None:
    advisory, entry = _browser_use()
    assert rn.other_registry(advisory, entry, own, _lookup(pypi=pypi)) == []


def test_a_registry_the_advisory_already_names_is_not_a_finding() -> None:
    advisory, entry = _browser_use()
    advisory["affected"].append(_browser_use("PyPI")[1])
    lookup = _lookup(pypi=({"0.6.0rc1", "1.0.0"}, BROWSER_USE))
    assert rn.other_registry(advisory, entry, {"0.9.0"}, lookup) == []


def test_a_range_that_names_no_version_is_not_a_finding() -> None:
    entry = _entry("x", "npm", {"introduced": "0"})
    assert rn.other_registry(_adv(), entry, {"1.0.0"}, _lookup(pypi=({"1.0.0"}, set()))) == []


def test_unknown_repositories_say_nothing() -> None:
    entry = _entry("plane", "PyPI", {"introduced": "0"}, {"fixed": "0.1.0"})
    assert rn.judge(_adv(), entry, {"0.1.0", "0.2.1"}, {"kemingy/plane"}) == []
    assert rn.judge(_adv("https://github.com/makeplane/plane"), entry, {"0.2.1"}, set()) == []


def test_githubs_bound_limits_the_range_as_scanners_read_it() -> None:
    # A last_known_affected bound below the newest releases means some are not flagged.
    entry = _entry("pkg", "PyPI", {"introduced": "0"}, {"fixed": "9.0.0"}, bound="<= 1.0.0")
    assert "every_release" not in rn.judge(_adv(), entry, {"1.0.0", "2.0.0"}, set())


def test_repos_reads_owner_and_repo_from_links() -> None:
    assert rn.repos(
        [
            "git+https://github.com/Yuhsak/mlflow.git",
            "https://github.com/advisories/GHSA-x",
            "https://github.com/mlflow/mlflow/pull/1",
        ]
    ) == {"yuhsak/mlflow", "mlflow/mlflow"}


def test_registry_reads_versions_and_links_per_ecosystem() -> None:
    pages = {
        "https://pypi.org/pypi/plane/json": {
            "info": {"home_page": "https://github.com/kemingy/Plane", "project_urls": None},
            "releases": {"0.2.1": [{}], "0.0.1": []},
        },
        "https://registry.npmjs.org/mlflow": {
            "versions": {"2.0.7": {}},
            "repository": {"url": "git+https://github.com/Yuhsak/mlflow.git"},
        },
    }

    def fetch(url: str) -> bytes | None:
        return json.dumps(pages[url]).encode() if url in pages else None

    assert rn.registry("PyPI", "plane", fetch) == ({"0.2.1"}, {"kemingy/plane"})
    assert rn.registry("npm", "mlflow", fetch) == ({"2.0.7"}, {"yuhsak/mlflow"})
    assert rn.registry("PyPI", "absent", fetch) is None


@pytest.mark.parametrize(
    ("name", "path"), [("ab", "2/ab"), ("abc", "3/a/abc"), ("russh", "ru/ss/russh")]
)
def test_crates_index_paths(name: str, path: str) -> None:
    assert rn._crates_path(name) == path


def test_only_range_candidates_fail_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [
        {
            "id": "GHSA-a",
            "kind": "other_project",
            "ecosystem": "npm",
            "package": "x",
            "published": "2026-12-01",
        },
    ]
    monkeypatch.setattr(rn, "find", lambda root, since: rows)
    monkeypatch.setattr(sys, "argv", ["registry_names.py", str(tmp_path)])
    assert rn.main() == 0
    rows.append(
        {
            "id": "GHSA-b",
            "kind": "every_release",
            "ecosystem": "npm",
            "package": "y",
            "published": "2026-12-02",
        }
    )
    assert rn.main() == 1
    out = capsys.readouterr().out
    assert "GHSA-b every_release" in out and "often a rename" in out


def test_checked_candidates_do_not_fail_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = [
        {
            "id": "GHSA-ffp3-3562-8cv3",
            "kind": "every_release",
            "ecosystem": "PyPI",
            "package": "praisonaiagents",
            "published": "2026-04-10",
        }
    ]
    monkeypatch.setattr(rn, "find", lambda root, since: rows)
    monkeypatch.setattr(sys, "argv", ["registry_names.py", str(tmp_path)])
    assert rn.main() == 0
