"""corrections/installable.py: does each open correction add releases people can install?"""

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "installable", ROOT / "corrections" / "installable.py"
)
installable = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installable)

# GHSA-x45f-j34v-75xm's correction, as sent: GitHub said fixed in 4.5, it was 4.5.03.
NUKEVIET = {
    "id": "TEST-nukeviet",
    "status": "open",
    "note": "",
    "correction": "",
    "affected": [
        {
            "package": {"ecosystem": "Packagist", "name": "nukeviet/nukeviet"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.5.03"}]}],
        }
    ],
}


def _packagist(versions):
    body = json.dumps({"packages": {"nukeviet/nukeviet": [{"version": v} for v in versions]}})
    return lambda url: body.encode() if "packagist" in url else None


def test_a_correction_whose_releases_packagist_never_listed_adds_none(monkeypatch):
    record = dict(
        NUKEVIET,
        upstream_affected=[
            {
                "package": {"ecosystem": "Packagist", "name": "nukeviet/nukeviet"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.5"}]}
                ],
            }
        ],
    )
    monkeypatch.setattr(installable.corr, "load", lambda: (record,))
    rows = installable.audit([record], _packagist(["4.0.24", "4.4.01", "4.6.00"]))
    assert rows == [
        {
            "id": "TEST-nukeviet",
            "package": "nukeviet/nukeviet",
            "ecosystem": "Packagist",
            "versions": [],
        }
    ]
    # Had Packagist listed 4.5.01, the correction would add it.
    rows = installable.audit([record], _packagist(["4.4.01", "4.5.01", "4.6.00"]))
    assert rows[0]["versions"] == ["4.5.01"]
    assert "**none**" in installable.report([dict(rows[0], versions=[])])


def test_an_unreadable_registry_is_unknown_not_fine():
    rows = installable.audit([dict(NUKEVIET, upstream_affected=[])], lambda url: None)
    assert rows[0]["versions"] is None
    assert "unknown" in installable.report(rows)


def test_registry_readers():
    pypi = {"releases": {"1.0": [{"yanked": False}], "1.1": [{"yanked": True}], "1.2": []}}
    assert installable.published("PyPI", "x", lambda u: json.dumps(pypi).encode()) == {"1.0"}
    go = b"v1.2.0\nv1.3.0\n"
    seen = []
    assert installable.published("Go", "github.com/Foo/bar", lambda u: seen.append(u) or go) == {
        "1.2.0",
        "1.3.0",
    }
    assert seen == ["https://proxy.golang.org/github.com/!foo/bar/@v/list"]
    meta = b"<metadata><versions><version>9.0.0</version><version>9.0.1</version></versions>"
    central = lambda u: meta if u.startswith("https://repo1.maven.org") else None  # noqa: E731
    assert installable.published("Maven", "org.apache.tomcat:tomcat-catalina", central) == {
        "9.0.0",
        "9.0.1",
    }
    gems = json.dumps([{"number": "2.0"}]).encode()
    assert installable.published("RubyGems", "rack", lambda u: gems) == {"2.0"}


def test_every_open_shipped_correction_is_audited():
    records = installable.corr.load()
    rows = installable.audit(records, lambda url: None)
    open_ids = {r["id"] for r in records if r["status"] == "open"}
    assert {r["id"] for r in rows} == open_ids


def test_maven_qualifiers_sort_as_maven_does():
    from depquiet.rangecheck_locks import vkey

    assert vkey("11.0.0-M2") < vkey("11.0.0-M19")  # was compared as text
    assert vkey("3.0.0.Final") == vkey("3.0.0") == vkey("3.0.0.GA")
    assert vkey("2.14.0.CR1") < vkey("2.14.0") < vkey("2.14.0.1")
