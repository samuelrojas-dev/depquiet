"""`depquiet advisory`: which published versions an advisory flags, and what is wrong with it."""

from __future__ import annotations

import json
from itertools import pairwise

import pytest

from depquiet import advisorycheck as ac
from depquiet.cli import main
from depquiet.mavenversion import MavenVersion
from depquiet.rangecheck_locks import version_key

GO = "https://proxy.golang.org/"


def osv(ecosystem: str, name: str, *events: dict[str, str], **extra: object) -> dict[str, object]:
    entry = {
        "package": {"ecosystem": ecosystem, "name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": list(events)}],
    }
    return {"id": "GHSA-test", "summary": "A bug", "affected": [entry], **extra}


def registry(pages: dict[str, object]):
    """Answers only what the test lists; anything else does not exist."""

    def get(url: str) -> bytes | None:
        body = pages.get(url)
        if isinstance(body, Exception):
            raise body
        return (
            None
            if body is None
            else body.encode()
            if isinstance(body, str)
            else json.dumps(body).encode()
        )

    return get


def npm(*versions: str) -> dict[str, object]:
    return {"https://registry.npmjs.org/left": {"versions": {v: {} for v in versions}}}


def codes(report: ac.AdvisoryReport) -> list[str]:
    return [p.code for package in report.packages for p in package.problems]


def test_a_sound_advisory_says_what_it_flags_and_what_it_leaves_out():
    record = osv("npm", "left", {"introduced": "2.0.0"}, {"fixed": "3.1.0"})
    report = ac.check(record, registry(npm("1.0.0", "2.0.0", "3.0.0", "3.1.0")))
    (package,) = report.packages
    assert codes(report) == []
    assert (package.flagged, package.published) == (2, 4)
    assert (package.lowest_flagged, package.highest_flagged) == ("2.0.0", "3.0.0")
    assert package.below == "1.0.0"
    assert (package.newest, package.newest_flagged) == ("3.1.0", False)
    text = ac.format_report(report)
    assert "Published versions: 2 affected, 2 not affected, 0 unknown." in text
    assert "Affected: 2.0.0 to 3.0.0." in text
    assert "Leaves out 1.0.0 and older" in text


def test_a_fix_the_registry_does_not_list():
    record = osv("npm", "left", {"introduced": "0"}, {"fixed": "2.0.1"})
    report = ac.check(record, registry(npm("1.0.0", "2.0.0", "2.1.0")))
    assert codes(report) == ["fix-not-published"]
    assert "The next release is 2.1.0." in report.packages[0].problems[0].message


def test_a_range_no_release_is_in_is_reported_once():
    record = osv("npm", "left", {"introduced": "4.0.0"}, {"fixed": "4.0.1"})
    assert codes(ac.check(record, registry(npm("1.0.0", "2.0.0")))) == ["matches-nothing"]


def test_a_package_the_registry_does_not_have():
    record = osv("npm", "left", {"introduced": "0"})
    assert codes(ac.check(record, registry({}))) == ["no-such-package"]


def test_no_answer_is_not_no_package():
    record = osv("npm", "left", {"introduced": "0"})
    down = {"https://registry.npmjs.org/left": ac.Unreadable("HTTP 503")}
    report = ac.check(record, registry(down))
    assert (codes(report), report.unread) == ([], 1)
    assert "not checked: HTTP 503" in ac.format_report(report)


def test_a_maven_package_outside_central_is_not_checked_instead_of_missing():
    report = ac.check(osv("Maven", "a:b", {"introduced": "0"}), registry({}))
    assert (codes(report), report.unread) == ([], 1)


def test_an_unknown_ecosystem_is_not_checked():
    assert ac.check(osv("NuGet", "x", {"introduced": "0"}), registry({})).unread == 1


def test_a_version_that_cannot_be_ordered_stops_the_claim_that_nothing_matches():
    record = osv("npm", "left", {"introduced": "4.0.0"})
    report = ac.check(record, registry(npm("1.0.0", "not a version")))
    assert codes(report) == []
    assert "0 affected, 1 not affected, 1 unknown." in ac.format_report(report)
    assert report.to_dict()["packages"][0]["unknown"] == 1


def test_a_bound_that_is_no_go_version_leaves_the_rest_unknown():
    """ "Not affected" would be a guess: the range was never compared with anything real."""
    record = osv("Go", "x.org/m", {"introduced": "0"}, {"fixed": "1.2.0-0.202303200735"})
    proxy = {
        "https://proxy.golang.org/x.org/m/@v/list": "v1.1.0\nv1.3.0\n",
        "https://proxy.golang.org/x.org/m/@latest": {"Version": "v1.3.0"},
    }
    (package,) = ac.check(record, registry(proxy)).packages
    assert "date-without-commit" in [p.code for p in package.problems]
    assert (package.flagged, package.unaffected, package.unknown) == (1, 0, 1)


def test_cargo_build_metadata_is_ignored():
    pages = {
        "https://crates.io/api/v1/crates/openssl-src/versions?per_page=100": {
            "versions": [{"num": "300.0.10+3.0.6"}, {"num": "300.0.11+3.0.7"}],
            "meta": {},
        }
    }
    record = osv("crates.io", "openssl-src", {"introduced": "300.0.0"}, {"fixed": "300.0.11"})
    report = ac.check(record, registry(pages))
    assert (codes(report), report.packages[0].highest_flagged) == ([], "300.0.10+3.0.6")


def go(name: str, tags: str, latest: str, **commits: str) -> dict[str, object]:
    base = f"{GO}{name}/"
    info = {f"{base}@v/{c}.info": {"Version": v} for c, v in commits.items()}
    return {f"{base}@v/list": tags, f"{base}@latest": {"Version": latest}, **info}


NEWEST = "v0.0.0-20260212201848-7aac2a2c5b7c"


def test_a_go_date_without_a_commit_flags_nothing():
    """MinIO's advisory for CVE-2023-28434."""
    record = osv("Go", "x.io/m", {"introduced": "0"}, {"fixed": "0.0.0-202303200415"})
    report = ac.check(record, registry(go("x.io/m", "", NEWEST)))
    assert codes(report) == ["date-without-commit", "matches-nothing"]


def test_the_right_go_pseudo_version_is_fine():
    record = osv(
        "Go", "x.io/m", {"introduced": "0"}, {"fixed": "0.0.0-20230320073215-67f4ba154a27"}
    )
    pages = go("x.io/m", "", NEWEST, **{"67f4ba154a27": "v0.0.0-20230320073215-67f4ba154a27"})
    assert codes(ac.check(record, registry(pages))) == []


@pytest.mark.parametrize(
    ("event", "named", "effect"),
    [
        ("fixed", "0.0.0-20250521183405-c7a690348df7", "vulnerable versions before it are missed"),
        ("fixed", "2.0.0-20250521183405-c7a690348df7", "the fixed version is still flagged"),
        ("introduced", "0.0.0-20250521183405-c7a690348df7", "before the bug are flagged"),
        ("introduced", "2.0.0-20250521183405-c7a690348df7", "first vulnerable versions are missed"),
    ],
)
def test_a_go_version_the_commit_does_not_have(event, named, effect):
    """Grafana's: after tag v1.9.1 a commit is v1.9.2-0.DATE-COMMIT, never v0.0.0-."""
    start = [] if event == "introduced" else [{"introduced": "0"}]
    real = "v1.9.2-0.20250521183405-c7a690348df7"
    pages = go("x.io/m", "v1.9.1\nv3.0.0+incompatible", "v3.0.0+incompatible", c7a690348df7=real)
    report = ac.check(osv("Go", "x.io/m", *start, {event: named}), registry(pages))
    wrong = [p.message for p in report.packages[0].problems if p.code == "wrong-go-version"]
    assert len(wrong) == 1
    assert effect in wrong[0]


def test_a_range_of_another_major_names_the_module_that_has_it():
    """argo-cd's: 2.x releases live in the /v2 module."""
    pages = go("x.io/m", "v1.8.7", "v1.8.7") | {f"{GO}x.io/m/v2/@v/list": "v2.3.0\nv2.3.17"}
    record = osv("Go", "x.io/m", {"introduced": "2.3.0"}, {"fixed": "2.3.17"})
    (problem,) = ac.check(record, registry(pages)).packages[0].problems
    assert problem.code == "matches-nothing"
    assert "x.io/m/v2" in problem.message


def test_a_commit_between_two_go_tags_counts_as_a_match():
    """No tag is in the range, but a commit after v1.0.0 can be."""
    record = osv(
        "Go", "x.io/m", {"introduced": "1.0.1-0.20240101000000-000000000000"}, {"fixed": "1.0.1"}
    )
    assert codes(ac.check(record, registry(go("x.io/m", "v1.0.0\nv1.0.1", "v1.0.1")))) == []


@pytest.mark.parametrize(
    "older_newer",
    [
        "1.0-alpha-1 1.0-alpha2",
        "1.0b1 1.0-milestone1",
        "1.0-milestone1 1.0.RC1",
        "1.0.RC1 1.0-SNAPSHOT",
        "1.0-SNAPSHOT 1.0",
        "1.0 1.0-sp",
        "1.0-sp 1.0-jre",
        "1.0-jre 1.0-1",
        "1.0-1 1.0.1",
        "2.9.0 2.9.0.pr1",
        "2.9.0.pr1 2.9.1",
        "32.0.0-android 32.0.0-jre",
        "1.5.2.1 1.5.2.1-PN",
        "9.4.17.v20190418 9.4.18.v20190429",
        "4.9.9.0 4.9.10.0",
    ],
)
def test_maven_order(older_newer):
    older, newer = map(MavenVersion, older_newer.split())
    assert older < newer
    assert not newer < older
    assert older != newer


@pytest.mark.parametrize(
    "same", ["1.0 1.0.0", "1 1.0.0.Final", "1.0-ga 1", "1.0rc1 1.0-cr1", "2.9.0.RELEASE 2.9"]
)
def test_maven_equal(same):
    a, b = map(MavenVersion, same.split())
    assert a == b
    assert not a < b


def test_the_command_reads_a_draft_and_exits_by_what_it_found(tmp_path, monkeypatch, capsys):
    draft = tmp_path / "draft.json"
    record = osv(
        "npm", "left", {"introduced": "0"}, {"fixed": "2.0.1"}, withdrawn="2026-01-02T00:00:00Z"
    )
    draft.write_text(json.dumps(record), encoding="utf-8")
    answers = {"now": registry(npm("2.0.0"))}
    monkeypatch.setattr(ac, "check", lambda r, _c=ac.check: _c(r, answers["now"]))
    assert main(["advisory", str(draft)]) == 1
    assert "Withdrawn on 2026-01-02" in capsys.readouterr().out
    assert main(["advisory", str(draft), "--json"]) == 1
    assert (
        json.loads(capsys.readouterr().out)[0]["packages"][0]["problems"][0]["code"]
        == "fix-not-published"
    )
    answers["now"] = registry(npm("2.0.0", "2.0.1"))
    assert main(["advisory", str(draft)]) == 0
    answers["now"] = registry({"https://registry.npmjs.org/left": ac.Unreadable("down")})
    assert main(["advisory", str(draft)]) == 2


def test_the_command_refuses_what_is_not_an_advisory(tmp_path, capsys):
    assert main(["advisory", str(tmp_path / "missing.json")]) == 2
    assert "no such file" in capsys.readouterr().err
    (tmp_path / "bad.json").write_text("[1]", encoding="utf-8")
    assert main(["advisory", str(tmp_path / "bad.json")]) == 2
    assert "not an OSV record" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("ecosystem", "ordered"),
    [
        ("npm", "2.2.7-1 2.2.7-patch.1 2.2.7-rc10 2.2.7-rc9 2.2.7 2.2.8-0 2.10.0"),
        ("crates.io", "0.0.0-prealpha 0.0.0 1.0.0-rc.9 1.0.0-rc.10 1.0.0"),
        ("RubyGems", "6.9.2 7.0.0.pre.rc2 7.0.0.pre.rc3 7.0.0 7.0.0.1 7.0.1.a 7.0.1 7.10"),
        ("Go", "0.0.0-20230621 0.0.0-20230320073215-67f4ba154a27 1.9.2-0.2025-c 1.9.2-rc1 1.9.2"),
        ("Maven", "2.8.9 2.9.0 2.9.0.pr1 2.9.1"),
    ],
)
def test_each_ecosystem_orders_its_versions_its_own_way(ecosystem, ordered):
    keys = [version_key(v, ecosystem) for v in ("0", *ordered.split())]
    assert all(a < b for a, b in pairwise(keys)), keys


@pytest.mark.parametrize(
    ("ecosystem", "same"),
    [
        ("RubyGems", "7.0.0-rc3 7.0.0.pre.rc3"),
        ("RubyGems", "1.0 1.0.0"),
        ("crates.io", "300.0.10+3.0.6 300.0.10"),
        ("Go", "2.3.0+incompatible 2.3.0"),
    ],
)
def test_two_spellings_of_one_version(ecosystem, same):
    a, b = (version_key(v, ecosystem) for v in same.split())
    assert a == b


def nuxt(end: str = "") -> dict[str, object]:
    record = osv("npm", "left", {"introduced": "4.0.0"}, {"fixed": "4.6.4"})
    old = osv("npm", "left", {"introduced": "3.0.0"})["affected"][0]
    if end:
        old["database_specific"] = {"last_known_affected_version_range": end}
    record["affected"].append(old)
    return record


def test_a_range_whose_end_the_osv_record_lost():
    """Nuxt's: "3.0.0 to 4.0.0, no patched version" also flags the fixed 4.6.4 on OSV.dev."""
    versions = registry(npm("3.21.11", "4.6.3", "4.6.4", "4.7.1"))
    (problem,) = ac.check(nuxt("< 4.0.0"), versions).packages[0].problems
    assert problem.code == "end-lost"
    assert "2 later versions, 4.6.4 to 4.7.1" in problem.message


def test_a_fix_another_range_still_flags():
    versions = registry(npm("3.21.11", "4.6.3", "4.6.4", "4.7.1"))
    (problem,) = ac.check(nuxt(), versions).packages[0].problems
    assert problem.code == "fix-still-flagged"
    assert problem.message.startswith("4.6.4 is named as fixed")


def test_a_limit_is_shown_and_ends_the_range():
    record = osv("npm", "left", {"introduced": "3.0.0"}, {"limit": "4.0.0"})
    (package,) = ac.check(record, registry(npm("3.21.11", "4.0.0"))).packages
    assert package.ranges == [">= 3.0.0, < 4.0.0 (no fix named)"]
    assert (package.problems, package.highest_flagged) == ([], "3.21.11")
