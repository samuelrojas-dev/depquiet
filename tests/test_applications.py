"""PHP applications whose advisories name something their lockfile does not hold.

The advisories and version files are the real ones, trimmed: Magento Open Source 2.4.7 locks
``magento/product-community-edition``, and GitHub's CosmicSting advisory (CVE-2024-34102,
exploited in 2024) names ``magento/community-edition``.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

import depquiet.engine as engine
import depquiet.parsers.osv as osv
from depquiet import applications
from depquiet.cli import main
from depquiet.engine import scan
from depquiet.models import FilterReason, Verdict, is_prerelease, version_key
from depquiet.parsers.osv import _extract_fix_version

SHOP = "magento/product-community-edition"
NAMED = "magento/community-edition"


def _record(cve: str, *names: str, fixed: str = "2.4.7-p1", level: str = "CRITICAL") -> dict:
    events = [{"introduced": "2.4.7-beta1"}, {"fixed": fixed}]
    if not fixed:
        events = [{"introduced": "2.4.7-beta1"}, {"last_affected": "2.4.7-p10"}]
    return {
        "id": f"GHSA-{cve}",
        "aliases": [cve],
        "summary": f"About {cve}",
        "database_specific": {"severity": level},
        "affected": [
            {
                "package": {"ecosystem": "Packagist", "name": name},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
            for name in names
        ],
    }


@pytest.fixture
def osv_has(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[dict[str, Any]]]:
    """OSV.dev's answer for each package name; ``asked`` keeps every query."""
    records: dict[str, list[dict[str, Any]]] = {"asked": []}

    def query(packages: list[tuple[str, str, str]]) -> dict[str, Any]:
        records["asked"].extend(packages)  # type: ignore[arg-type]
        return {"results": [{"vulns": list(records.get(n, []))} for n, _, _ in packages]}

    monkeypatch.setattr(osv, "query_osv_batch", query)
    monkeypatch.setattr(engine, "resolve_cve_aliases", lambda _vulns: 0)
    monkeypatch.setattr(engine.EpssFilter, "lookup", lambda *_a: None)
    return records


def _shop(project: Path, *more: str) -> Path:
    packages = [{"name": SHOP, "version": "2.4.7"}, *({"name": m, "version": "1.0"} for m in more)]
    (project / "composer.lock").write_text(json.dumps({"packages": packages}), encoding="utf-8")
    manifest = {"name": "magento/project-community-edition", "require": {SHOP: "2.4.7"}}
    (project / "composer.json").write_text(json.dumps(manifest), encoding="utf-8")
    (project / "app.php").write_text("<?php echo 1;\n", encoding="utf-8")
    return project


# ------------------------------------------------ installed under another name


def test_a_magento_shop_gets_the_alerts_that_name_its_repository(
    tmp_path: Path, osv_has: dict[str, Any]
) -> None:
    osv_has[NAMED] = [_record("CVE-2024-34102", NAMED), _record("CVE-2026-75650", NAMED, fixed="")]
    result = scan(_shop(tmp_path))
    assert (NAMED, "2.4.7", "Packagist") in osv_has["asked"]
    first, second = result.results
    assert (first.vuln.cve, first.vuln.package, first.vuln.version) == (
        "CVE-2024-34102",
        SHOP,
        "2.4.7",
    )
    assert first.vuln.fix_version == "2.4.7-p1" and second.vuln.fix_version == ""
    assert first.vuln.application == "Magento Open Source 2.4.7"
    assert (first.vuln.advisory_name, first.vuln.manifest) == (NAMED, "composer.lock")
    # Nothing imports the metapackage a shop is installed with, and the shop still runs it.
    assert {r.verdict for r in result.results} == {Verdict.ACTION}
    assert first.evidence is not None and NAMED in first.evidence.observations[0]


def test_an_advisory_that_names_a_locked_package_is_left_to_that_name(
    tmp_path: Path, osv_has: dict[str, Any]
) -> None:
    """Its range for the locked package decides: it may say this release is not affected."""
    osv_has[NAMED] = [
        _record("CVE-1", NAMED, SHOP),
        _record("CVE-2", NAMED, "Magento/Module-Checkout"),
        _record("CVE-3", NAMED),
        _record("CVE-4", NAMED),
    ]
    osv_has[SHOP] = [_record("CVE-3", SHOP)]
    result = scan(_shop(tmp_path, "magento/module-checkout"))
    found = sorted((r.vuln.cve, r.vuln.application) for r in result.results)
    assert found == [("CVE-3", ""), ("CVE-4", "Magento Open Source 2.4.7")]


def test_an_adobe_commerce_shop(
    tmp_path: Path, osv_has: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    """Adobe Commerce is built on Magento Open Source and has the same version numbers. Four of
    five public lockfiles read have only its own package; the fifth has both."""
    osv_has[NAMED] = [_record("CVE-2024-34102", NAMED)]
    lock = {"packages": [{"name": "magento/product-enterprise-edition", "version": "2.4.7"}]}
    (tmp_path / "composer.lock").write_text(json.dumps(lock), encoding="utf-8")
    assert main(["--path", str(tmp_path), "--no-corrections"]) == 1
    text = " ".join("".join(capsys.readouterr()).split())
    assert f"Adobe Commerce 2.4.7: 1 alert under the name its advisories use, {NAMED}" in text
    assert "magento/product-enterprise-edition, built on the same release, so" in text
    # Some lock both: one set of alerts, and one line.
    lock["packages"].insert(0, {"name": SHOP, "version": "2.4.7"})
    (tmp_path / "composer.lock").write_text(json.dumps(lock), encoding="utf-8")
    assert [r.vuln.package for r in scan(tmp_path).results] == [SHOP]
    main(["--path", str(tmp_path), "--no-corrections"])
    assert "Adobe Commerce" not in "".join(capsys.readouterr())


def test_the_report_says_why_other_scanners_are_silent(
    tmp_path: Path, osv_has: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    osv_has[NAMED] = [_record("CVE-2024-34102", NAMED), _record("CVE-2026-75650", NAMED, fixed="")]
    assert main(["--path", str(_shop(tmp_path)), "--no-corrections"]) == 1
    text = " ".join("".join(capsys.readouterr()).split())
    assert f"{SHOP} 2 alerts FIX: update to 2.4.7-p1 (1 list no fixed release)" in text
    assert f"Magento Open Source 2.4.7: 2 alerts under the name its advisories use, {NAMED}" in text
    assert "misses them. Adobe also publishes separate patches" in text


def test_json_keeps_what_explain_needs(
    tmp_path: Path, osv_has: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    osv_has[NAMED] = [_record("CVE-2024-34102", NAMED)]
    main(["--path", str(_shop(tmp_path)), "--no-corrections", "--json"])
    out = capsys.readouterr().out
    report = json.loads(out)
    row = report["results"][0]
    assert (row["application"], row["advisory_name"]) == ("Magento Open Source 2.4.7", NAMED)
    assert row["manifest"] == "composer.lock"
    assert report["applications"] == [
        {
            "application": "Magento Open Source",
            "version": "2.4.7",
            "package": SHOP,
            "advisory_names": [NAMED],
            "file": "",
            "checked": True,
            "alerts": 1,
        }
    ]
    saved = tmp_path / "report.json"
    saved.write_text(out, encoding="utf-8")
    assert main(["explain", "CVE-2024-34102", "--from-json", str(saved)]) == 0
    assert "Magento Open Source 2.4.7" in capsys.readouterr().out


def test_a_clean_application_is_said_to_be_checked(
    tmp_path: Path, osv_has: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--path", str(_shop(tmp_path)), "--no-corrections"]) == 0
    text = " ".join("".join(capsys.readouterr()).split())
    assert f"Magento Open Source 2.4.7: no advisory that names {NAMED} covers this" in text
    assert "Adobe" not in text


@pytest.mark.parametrize("version", ["dev-main", "5.2.x-dev"])
def test_a_development_version_is_said_to_be_unchecked(
    tmp_path: Path, osv_has: dict[str, Any], capsys: pytest.CaptureFixture[str], version: str
) -> None:
    lock = {"packages": [{"name": "mautic/core-lib", "version": version}]}
    (tmp_path / "composer.lock").write_text(json.dumps(lock), encoding="utf-8")
    osv_has["mautic/core"] = [_record("CVE-1", "mautic/core")]
    assert main(["--path", str(tmp_path), "--no-corrections"]) == 0
    assert "mautic/core" not in {name for name, _, _ in osv_has["asked"]}
    text = " ".join("".join(capsys.readouterr()).split())
    assert f"Mautic {version}: not checked, this version is not a release of mautic/core." in text


def test_an_sbom_that_lists_the_locked_name(tmp_path: Path, osv_has: dict[str, Any]) -> None:
    osv_has[NAMED] = [_record("CVE-2024-34102", NAMED)]
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "library",
                "name": SHOP,
                "version": "2.4.7",
                "purl": f"pkg:composer/{SHOP}@2.4.7",
            }
        ],
    }
    result = scan(tmp_path, audit_json=bom)
    assert [(r.vuln.package, r.vuln.application) for r in result.results] == [
        (SHOP, "Magento Open Source 2.4.7")
    ]


def test_another_scanners_report_may_leave_them_out(
    tmp_path: Path,
    osv_has: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import io

    trivy = {"SchemaVersion": 2, "Results": [{"Target": "composer.lock", "Type": "composer"}]}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(trivy)))
    main(["--path", str(_shop(tmp_path)), "--stdin", "--no-corrections"])
    text = " ".join("".join(capsys.readouterr()).split())
    assert osv_has["asked"] == []
    assert "run depquiet without --stdin to check" in text and NAMED in text


# ------------------------------------------------ the project is the application

VERSION_FILES = {
    "Moodle": ("version.php", "$release  = '4.3.1 (Build: 20231211)'; // Human-friendly", "4.3.1"),
    "Moodle, weekly": ("public/version.php", "$release = '5.0.2+ (Build: 20250905)';", "5.0.2"),
    "Dolibarr": ("htdocs/filefunc.inc.php", "\tdefine('DOL_VERSION', '21.0.1');", "21.0.1"),
    "Dolibarr 23": (
        "htdocs/version.inc.php",
        "define('DOL_MAJOR_VERSION', '24');\ndefine('DOL_MINOR_VERSION', '0.5');\n\n\n"
        "define('DOL_VERSION', constant('DOL_MAJOR_VERSION').'.'.constant('DOL_MINOR_VERSION'));",
        "24.0.5",
    ),
    "phpMyAdmin": ("libraries/Config.php", "$this->set('PMA_VERSION', '4.7.4');", "4.7.4"),
    "Grav": ("system/defines.php", 'define("GRAV_VERSION", "2.2.48");', "2.2.48"),
    "Joomla": (
        "libraries/src/Version.php",
        "Joomla\n public const MAJOR_VERSION = 5;\n /** x */\n public const MINOR_VERSION = 2;\n"
        " /** x */\n public const PATCH_VERSION = 3;",
        "5.2.3",
    ),
    "Joomla 3": (
        "libraries/cms/version/version.php",
        "public $PRODUCT = 'Joomla!';\npublic $RELEASE = '3.4';\npublic $DEV_LEVEL = '0';",
        "3.4.0",
    ),
    "Concrete CMS": ("concrete/config/concrete.php", "'version' => '9.3.3',", "9.3.3"),
    "MediaWiki": ("includes/Defines.php", "define( 'MW_VERSION', '1.43.1' );", "1.43.1"),
    "MantisBT": ("core/constant_inc.php", "define( 'MANTIS_VERSION', '2.27.0' );", "2.27.0"),
    "Admidio": (
        "system/bootstrap/constants.php",
        "const ADMIDIO_VERSION_MAIN = 5;\nconst ADMIDIO_VERSION_MINOR = 0;\n"
        "const ADMIDIO_VERSION_PATCH = 0;",
        "5.0.0",
    ),
}


@pytest.mark.parametrize("name", VERSION_FILES)
def test_the_version_file_of_an_application(tmp_path: Path, name: str) -> None:
    file, text, version = VERSION_FILES[name]
    (tmp_path / file).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / file).write_text(f"<?php\n{text}\n", encoding="utf-8")
    (app,) = applications.at(tmp_path)
    assert name.startswith(app.product) and (app.version, app.file) == (version, file)


def test_a_file_that_only_looks_like_one_is_not_read(tmp_path: Path) -> None:
    """``version`` and ``app/version.txt`` are common names: another file must confirm them."""
    (tmp_path / "version").write_text("v24.10.1\n", encoding="utf-8")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "version.txt").write_text("2.16.2", encoding="utf-8")
    (tmp_path / "version.php").write_text("<?php $release = '1.0';", encoding="utf-8")
    assert applications.at(tmp_path) == []
    (tmp_path / "composer.json").write_text('{"name": "bookstackapp/bookstack"}', encoding="utf-8")
    (app,) = applications.at(tmp_path)
    assert (app.title, app.named) == ("BookStack 24.10.1", ("ssddanbrown/bookstack",))


def test_an_application_is_checked_without_a_lockfile(
    tmp_path: Path, osv_has: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "version.php").write_text(
        "<?php\n$release = '4.3.1 (Build: 20231211)';\n", encoding="utf-8"
    )
    osv_has["moodle/moodle"] = [_record("CVE-2024-1", "moodle/moodle", fixed="4.3.2")]
    assert main(["--path", str(tmp_path), "--no-corrections"]) == 1
    text = " ".join("".join(capsys.readouterr()).split())
    assert "Moodle 4.3.1 itself (version read in version.php): 1 alert." in text
    assert "a scanner that reads lockfiles misses it" in text
    assert "There is no composer.lock, so what the application depends on was not checked." in text
    (row,) = scan(tmp_path).results
    assert (row.vuln.package, row.vuln.manifest) == ("moodle/moodle", "version.php")


def test_no_alert_is_not_said_to_be_safe(
    tmp_path: Path, osv_has: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    """GitHub has 28 advisories for MediaWiki, none since October 2023."""
    (tmp_path / "includes").mkdir()
    (tmp_path / "includes" / "Defines.php").write_text("define( 'MW_VERSION', '1.41.0' );")
    assert main(["--path", str(tmp_path), "--no-corrections"]) == 0
    text = " ".join("".join(capsys.readouterr()).split())
    assert "no known vulnerabilities" not in text
    assert "no advisory that names mediawiki/core covers this release." in text
    assert "check its security releases too" in text


def test_next_to_npm_the_application_is_checked_too(
    tmp_path: Path, osv_has: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """BookStack keeps a package-lock.json for its editor and its own version in ``version``."""
    monkeypatch.setattr(engine, "_run_scanner", lambda pm, _project, **_k: ([], pm, "", True))
    (tmp_path / "package-lock.json").write_text('{"packages": {}}', encoding="utf-8")
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "composer.json").write_text('{"name": "bookstackapp/bookstack"}', encoding="utf-8")
    (tmp_path / "version").write_text("v21.10\n", encoding="utf-8")
    osv_has["ssddanbrown/bookstack"] = [_record("CVE-1", "ssddanbrown/bookstack", fixed="21.11")]
    result = scan(tmp_path)
    assert result.package_manager == "npm+osv"
    assert [r.vuln.application for r in result.results] == ["BookStack 21.10"]
    offline = scan(tmp_path, skip_epss=True)
    assert offline.note == (
        "The application itself was not scanned: that needs OSV.dev, and --offline is set."
    )


# ------------------------------------------------ a clone of its repository


def _git(project: Path, *args: str) -> None:
    identity = ("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false")
    subprocess.run(["git", "-C", str(project), *identity, *args], check=True, capture_output=True)


@pytest.fixture
def clone(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q")
    (tmp_path / "composer.lock").write_text('{"packages": []}', encoding="utf-8")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "release")
    return tmp_path


@pytest.mark.parametrize(
    ("url", "tag", "title", "named"),
    [
        ("https://github.com/kimai/kimai.git", "2.30.0", "kimai/kimai 2.30.0", "kevinpapst/kimai2"),
        ("git@github.com:Kevinpapst/Kimai2", "2.30.0", "kevinpapst/kimai2", "kevinpapst/kimai2"),
        ("https://github.com/librenms/librenms", "24.9.1", "LibreNMS 24.9.1", "librenms/librenms"),
        ("https://github.com/mantisbt/mantisbt/", "release-2.27.0", "MantisBT 2.27.0", "mantisbt"),
    ],
)
def test_the_release_tag_of_a_clone(
    clone: Path, url: str, tag: str, title: str, named: str
) -> None:
    _git(clone, "remote", "add", "origin", url)
    _git(clone, "tag", tag)
    # LibreNMS 24.9.1 still says 24.9.0 in this file: the tag is right.
    (clone / "LibreNMS" / "Util").mkdir(parents=True)
    (clone / "LibreNMS" / "Util" / "Version.php").write_text("const VERSION = '24.9.0'")
    (app,) = applications.at(clone)
    assert app.title.startswith(title) and named in app.named[0]
    assert applications.unread(clone) == ""


def test_a_clone_between_releases_is_said_to_be_unchecked(
    clone: Path, osv_has: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    _git(clone, "remote", "add", "origin", "https://github.com/kimai/kimai")
    assert applications.at(clone) == []
    assert "name kevinpapst/kimai2 and kimai/kimai, which" in applications.unread(clone)
    lock = {"packages": [{"name": "a/b", "version": "1.0"}]}
    (clone / "composer.lock").write_text(json.dumps(lock), encoding="utf-8")
    assert main(["--path", str(clone), "--no-corrections"]) == 0
    text = " ".join("".join(capsys.readouterr()).split())
    assert "The application itself was not checked" in text


def test_an_application_whose_advisories_use_two_names(
    clone: Path, osv_has: dict[str, Any]
) -> None:
    _git(clone, "remote", "add", "origin", "https://github.com/kimai/kimai")
    _git(clone, "tag", "2.15.0")
    old, new = "kevinpapst/kimai2", "kimai/kimai"
    osv_has[old] = [_record("CVE-1", old, fixed="2.16.0"), _record("CVE-2", old, new, fixed="2.17")]
    osv_has[new] = [_record("CVE-2", old, new, fixed="2.17"), _record("CVE-3", new, fixed="2.18")]
    results = scan(clone).results
    assert sorted((r.vuln.cve, r.vuln.package, r.vuln.advisory_name) for r in results) == [
        ("CVE-1", new, old),
        ("CVE-2", new, old),
        ("CVE-3", new, new),
    ]
    for r in results:
        assert r.evidence is not None and "itself" in r.evidence.observations[0]


@pytest.mark.parametrize("url", ["https://github.com/me/shop", "https://git.example.com/a/b", ""])
def test_the_tags_of_a_project_of_ones_own_mean_nothing(clone: Path, url: str) -> None:
    """An online store that started from bagisto/bagisto has version numbers of its own."""
    (clone / "composer.json").write_text('{"name": "bagisto/bagisto"}', encoding="utf-8")
    if url:
        _git(clone, "remote", "add", "origin", url)
    _git(clone, "tag", "v1.0.0")
    assert applications.at(clone) == [] and applications.unread(clone) == ""


@pytest.mark.parametrize(
    ("tag", "version"),
    [
        ("v2.3.0", "2.3.0"),
        ("release-2.27.0", "2.27.0"),
        ("2.4.7-p3", "2.4.7-p3"),
        ("4.0.0-RC1", "4.0.0-RC1"),
        ("nightly", ""),
        ("release", ""),
        ("", ""),
    ],
)
def test_the_version_a_tag_names(tag: str, version: str) -> None:
    assert applications.version_of(tag) == version


# ------------------------------------------------ Composer's patch releases


def test_a_patch_release_comes_after_its_release() -> None:
    """Before 0.115, 2.4.7 would have been sent to 2.4.8-p3, "a pre-release"."""
    ranges = [("2.4.8-beta1", "2.4.8-p3"), ("2.4.7-beta1", "2.4.7-p8"), ("0", "2.4.6-p13")]
    record = {
        "affected": [
            {
                "package": {"ecosystem": "Packagist", "name": NAMED},
                "ranges": [{"events": [{"introduced": low}, {"fixed": high}]}],
            }
            for low, high in ranges
        ]
    }
    assert _extract_fix_version(record, NAMED, "2.4.7") == "2.4.7-p8"
    assert _extract_fix_version(record, NAMED, "2.4.7-p3") == "2.4.7-p8"
    assert _extract_fix_version(record, NAMED, "2.4.8") == "2.4.8-p3"
    assert max(["2.4.7-p9", "2.4.7-p10", "2.4.7"], key=version_key) == "2.4.7-p10"


@pytest.mark.parametrize("version", ["2.4.7-p8", "2.4.4-p13", "1.0.0-patch1", "1.0.0-pl2"])
def test_a_patch_release_is_not_a_prerelease(version: str) -> None:
    assert not is_prerelease(version)


@pytest.mark.parametrize(
    "version", ["2.0.0-beta.1", "2.4.9-alpha3", "2.2.7-patch.1", "1.0-preview2"]
)
def test_these_still_are(version: str) -> None:
    assert is_prerelease(version)


# ------------------------------------------------ the data


def test_every_row_can_be_used() -> None:
    data = applications.load()
    for row in data["itself"]:
        re.compile(row["version"])
        assert row["files"] and row["named"] and "{" in row["tags"], row["product"]
        # A gap without a bound is a quadratic search in a file made for it.
        assert r"[\s\S]*" not in row["version"], row["product"]
    for row in data["installed"]:
        assert row["package"] == row["package"].lower() and row["package"] not in row["named"]
    for repository, named in data["cloned"].items():
        assert re.fullmatch(r"[a-z0-9_.-]+/[a-z0-9_.-]+", repository) and named, repository
    # Their users start a project of their own from these.
    assert not {"laravel/laravel", "shopware/production"} & set(data["cloned"])


def test_no_filter_calls_an_application_unused(tmp_path: Path, osv_has: dict[str, Any]) -> None:
    osv_has[NAMED] = [_record("CVE-1", NAMED)]
    (row,) = scan(_shop(tmp_path)).results
    assert not {FilterReason.UNREACHABLE, FilterReason.DEV_DEPENDENCY} & set(row.reasons)
