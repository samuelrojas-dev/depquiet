import itertools
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import go_versions

from depquiet import corrections
from depquiet.rangecheck_locks import covered, go_key, vkey

GRAFANA = "github.com/grafana/grafana"


def advisory(fixed, module=GRAFANA):
    rng = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}
    pkg = {"ecosystem": "Go", "name": module}
    return {"id": "GHSA-test", "affected": [{"package": pkg, "ranges": [rng]}]}


def test_go_order_places_pseudo_versions():
    order = [
        "0",
        "v0.0.0-20250521183405-c7a690348df7",
        "v1.9.1",
        "v1.9.2-0.20240724181030-49c756d77483",
        "v1.9.2-0.20250521183405-c7a690348df7",
        "v1.9.2-20240101000000-aaaaaaaaaaaa",
        "v1.9.2-rc.1",
        "v1.9.2",
        "v6.1.6+incompatible",
    ]
    keys = [go_key(v) for v in order]
    assert None not in keys
    assert all(a < b for a, b in itertools.pairwise(keys))
    assert vkey(order[1]) is None  # other ecosystems keep leaving these out


def test_a_range_from_zero_covers_the_first_pseudo_versions():
    affected = advisory("0.0.0-20250521183405-c7a690348df7")["affected"]
    assert covered(affected, "0.0.0-20240101000000-aaaaaaaaaaaa")
    assert not covered(affected, "0.0.0-20260101000000-aaaaaaaaaaaa")


@pytest.mark.parametrize(
    ("listed", "real", "effect"),
    [
        ("0.0.0-20250521183405-c7a690348df7", "v1.9.2-0.20250521183405-c7a690348df7", "missed"),
        (
            "1.0.1-20260311144920-9eb2d33064b7",
            "v1.0.1-0.20260311144920-9eb2d33064b7",
            "false alarm",
        ),
        (
            "0.7.1-0.20250129155113-4c6e03c463141",
            "v0.7.1-0.20250129155113-4c6e03c46314",
            "false alarm",
        ),
        ("1.9.2-0.20250521183405-c7a690348df7", "v1.9.2-0.20250521183405-c7a690348df7", None),
    ],
)
def test_the_effect_of_a_wrong_version(listed, real, effect):
    asked = []

    def lookup(module, commit):
        asked.append(commit)
        return real

    found, unread = go_versions.find([advisory(listed)], lookup)
    assert [r["effect"] for r in found] == ([effect] if effect else [])
    assert unread == 0
    assert len(asked[0]) == 12  # an overlong hash is looked up by its real part


@pytest.mark.parametrize("fixed", ["0.0.0-20230621", "0.0.0-202303200415"])
def test_a_date_without_a_commit_covers_no_real_version(fixed):
    def lookup(module, commit):
        pytest.fail("nothing to look up")

    adv = advisory(fixed, "github.com/minio/minio")
    (row,) = go_versions.find([adv], lookup)[0]
    assert (row["effect"], row["event"]) == ("missed", "fixed")
    assert not covered(adv["affected"], "0.0.0-20220101000000-aaaaaaaaaaaa")


def test_an_unreadable_module_is_counted_not_called_right():
    def lookup(module, commit):
        raise go_versions.Unreadable(module)

    assert go_versions.find([advisory("0.0.0-20250521183405-c7a690348df7")], lookup) == ([], 1)


def test_a_locked_pseudo_version_is_checked_against_the_corrections(monkeypatch):
    record = {
        "id": "GHSA-test",
        "status": "open",
        "note": "n.",
        "correction": "c",
        "affected": advisory("1.9.2-0.20250521183405-c7a690348df7")["affected"],
        "upstream_affected": advisory("0.0.0-20250521183405-c7a690348df7")["affected"],
    }
    monkeypatch.setattr(corrections, "load", lambda: (record,))
    old = (GRAFANA, "v1.9.2-0.20240724181030-49c756d77483", "Go")
    new = (GRAFANA, "v1.9.2-0.20260616075434-82ef13993059", "Go")
    (found,) = corrections.check([old, new])
    assert found.version == old[1].removeprefix("v")
    assert found.upgrade_to == "1.9.2-0.20250521183405-c7a690348df7"
