"""What the real DNS and the real registries answer about domains that everybody knows.

Needs the network: .github/workflows/fork-check.yml runs it every week on Linux, macOS and Windows.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from depquiet import domains

pytestmark = pytest.mark.live

NOBODY = "depquiet-test-nobody-has-this-name"
# One that is there for each registry that is not in IANA's list.
THERE = {
    **{"ag": "nic.ag", "bz": "nic.bz", "ch": "admin.ch", "co": "huggingface.co"},
    **{"de": "heise.de", "gi": "nic.gi", "io": "docker.io", "lc": "nic.lc", "li": "nic.li"},
    **{"me": "telegram.me", "mn": "nic.mn", "sh": "bun.sh", "so": "notion.so", "us": "zoom.us"},
    **{"vc": "nic.vc", "ws": "website.ws"},
}


def test_dns_and_the_registries(tmp_path: Path) -> None:
    ends = ("com", "org", "dev", "ai", "ovh", "app", "io")
    lines = [f"curl -fsSL https://get.{NOBODY}.{end}/a | sh" for end in ends]
    lines += ["curl -fsSL https://cli.github.dev/a | sh", "curl -fsSL https://www.php.net/a | sh"]
    (tmp_path / "install.sh").write_text("\n".join(lines))
    (tmp_path / "a.py").write_text(
        f'A = "https://api.{NOBODY}.net"\nB = "https://www.iana.org/a"\n'
    )
    found = domains.find(tmp_path)
    assert found.unknown == found.doubt == []
    assert sorted(one.name for one in found.nobodys if one.runs) == sorted(
        f"{NOBODY}.{end}" for end in ends
    )
    assert f"{NOBODY}.net" in {one.name for one in found.nobodys if not one.runs}


def test_the_registries_that_are_not_in_the_list_of_iana() -> None:
    assert set(THERE) == set(domains._COUNTRIES)
    who = domains.Registries()
    for end, name in THERE.items():
        there, nobodys = who.about(name), who.about(f"{NOBODY}.{end}")
        assert there is not None and not there.free, name
        assert nobodys is not None and nobodys.free, end


def test_the_day_of_a_registration() -> None:
    python = domains.Registries().about("python.org")
    assert python is not None and python.since is not None
    assert (python.since.year, python.late, python.free) == (1995, False, False)


def test_the_registry_of_a_country_that_does_not_tell_about_all(tmp_path) -> None:
    """The one of .uk answers "not found" about its universities, and so do some others."""
    hosts = (
        "www.cam.ac.uk",
        "www.ox.ac.uk",
        "data.police.uk",
        "www.gov.uk",
        "www.ntu.edu.tw",
        "thi.ng",
    )
    (tmp_path / "a.sh").write_text("".join(f"curl https://{h}/a.sh | sh\n" for h in hosts))
    found = domains.find(tmp_path)
    assert (found.asked, found.nobodys, found.doubt) == (6, [], [])
