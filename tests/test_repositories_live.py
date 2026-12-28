"""What the real GitHub answers about addresses that everybody knows.

Needs the network: .github/workflows/fork-check.yml runs it every week on Linux, macOS and Windows.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from depquiet import catalogs, repositories

pytestmark = pytest.mark.live

NOBODY = "depquiet-test-nobody-has-this-name"  # nothing takes code from it


def test_where_the_addresses_lead(tmp_path: Path) -> None:
    addresses = ("ambv/black", "psf/black", "PSF/Black", "psf/not-a-repository", f"{NOBODY}/tool")
    text = "".join(f"git clone https://github.com/{address}\n" for address in addresses)
    (tmp_path / "README.md").write_text(text)
    found = repositories.find(tmp_path)
    assert found.unknown == []
    assert [(n.name, n.now) for n in found.nobodys] == [(f"{NOBODY}/tool", "")]
    assert found.moved == {"ambv/black": "psf/black"}  # Black went from its author to the PSF
    assert found.lost == ["psf/not-a-repository"]


def test_a_list(tmp_path: Path) -> None:
    file = tmp_path / "plugins.json"
    file.write_text(f'["ambv/black", "psf/requests", "{NOBODY}/tool"]')
    report = catalogs.read(file)
    assert (report.repositories, report.accounts, report.unknown) == (3, 3, [])
    assert [(n.name, n.now) for n in report.nobodys] == [(f"{NOBODY}/tool", "")]
