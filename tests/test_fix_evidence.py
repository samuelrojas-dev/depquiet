"""Fix-commit evidence: which code an advisory's fix changed, and whether the project loads it.

Every test builds a small virtualenv on disk and fakes the network.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from depquiet import fixevidence as fe

URWID_INIT = '''"""urwid, as 3.0.3 lays out its lazy loaders."""
import importlib
import typing

from urwid import display
from urwid.widget import ListWalker

if typing.TYPE_CHECKING:
    from urwid.display import lcd

_moved_warn = {"web_display": "urwid.display.web", "lcd_display": "urwid.display.lcd"}


def __getattr__(name):
    if name in _moved_warn:
        return importlib.import_module(_moved_warn[name])
    raise AttributeError(name)
'''

DISPLAY_INIT = """import importlib
from . import raw

__all__ = ("raw", "web")
_lazy_load = frozenset(("web", "lcd"))


def __getattr__(name):
    if name in _lazy_load:
        return importlib.import_module(f"{__package__}.{name}")
    raise AttributeError(name)
"""


def make_env(root: Path, dist: str, version: str, files: dict[str, str], **extra: str) -> Path:
    site = root / ".venv" / "lib" / "python3.12" / "site-packages"
    for rel, text in files.items():
        (site / rel).parent.mkdir(parents=True, exist_ok=True)
        (site / rel).write_text(text)
    info = site / f"{dist}-{version}.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {dist}\nVersion: {version}\n")
    (info / "RECORD").write_text("".join(f"{rel},,\n" for rel in files))
    if "entry_points" in extra:
        (info / "entry_points.txt").write_text(extra["entry_points"])
    return site


def urwid_env(root: Path) -> Path:
    return make_env(
        root,
        "urwid",
        "3.0.3",
        {
            "urwid/__init__.py": URWID_INIT,
            "urwid/widget.py": "class ListWalker: ...\n",
            "urwid/display/__init__.py": DISPLAY_INIT,
            "urwid/display/raw.py": "X = 1\n",
            "urwid/display/web.py": "def handle_short_request(): ...\n",
            "urwid/display/lcd.py": "Y = 1\n",
        },
    )


def judge(project: Path, module: str) -> tuple[str, str, list[str]]:
    env = fe.Environment(fe.site_dirs(project))
    return fe.Analysis(project, env).judge(module)


# ------------------------------------------------------------------ commits


def test_fix_commits_reads_github_commit_links_once_each() -> None:
    refs = [
        "https://github.com/urwid/urwid/security/advisories/GHSA-cp25-j9x5-p5xm",
        "https://github.com/urwid/urwid/pull/1201",
        "https://github.com/urwid/urwid/commit/b79d9a96843a6f5950bb2bfab5d059bdc61c538b",
        "https://github.com/urwid/urwid/commit/b79d9a9",
        "https://github.com/a/b/pull/7/commits/0123456789abcdef0123456789abcdef01234567",
        "https://github.com/a/b.git/commit/abcdef1.patch",
        "https://gitlab.com/x/y/-/commit/abcdef1",
    ]
    commits = fe.fix_commits(refs)
    assert [(c.owner, c.repo, c.sha) for c in commits] == [
        ("urwid", "urwid", "b79d9a96843a6f5950bb2bfab5d059bdc61c538b"),
        ("a", "b", "0123456789abcdef0123456789abcdef01234567"),
        ("a", "b", "abcdef1"),
    ]


# --------------------------------------------------------------- the verdicts


def test_lazy_loader_module_is_not_loaded_and_the_gate_is_named(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "app.py").write_text("import urwid\n\nw = urwid.ListWalker()\n")
    verdict, detail, _ = judge(tmp_path, "urwid.display.web")
    assert verdict == "not_loaded"
    assert detail == (
        "your code imports urwid, which does not load urwid.display.web; only using "
        "urwid.display.web or urwid.web_display would, and nothing does."
    )


def test_using_the_lazy_name_counts_as_importing_it(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "app.py").write_text("import urwid\n\nscreen = urwid.web_display.Screen\n")
    verdict, detail, chain = judge(tmp_path, "urwid.display.web")
    assert verdict == "imported"
    assert detail == "app.py:3 uses urwid.web_display, which loads urwid.display.web."
    assert chain == ["urwid.web_display", "urwid.display.web"]


def test_attribute_through_a_bound_name_and_star_import(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "a.py").write_text("from urwid import display as d\n\nd.web.Screen()\n")
    assert judge(tmp_path, "urwid.display.web")[0] == "imported"
    (tmp_path / "a.py").write_text("from urwid.display import *\n")
    # __all__ names web, and a star import asks the lazy loader for it.
    assert judge(tmp_path, "urwid.display.web")[0] == "imported"


def test_a_module_level_import_chain_is_loaded(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "app.py").write_text("import urwid\n")
    verdict, detail, chain = judge(tmp_path, "urwid.display.raw")
    assert verdict == "loaded"
    assert chain == ["urwid", "urwid.display", "urwid.display.raw"]
    assert detail.endswith("app.py:1 imports urwid.")


def test_type_checking_imports_do_not_load(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "app.py").write_text("import urwid\n")
    # urwid imports lcd only under TYPE_CHECKING; its lazy loaders still name it.
    assert judge(tmp_path, "urwid.display.lcd")[0] == "not_loaded"


def test_an_import_inside_a_loaded_function_can_load_later(tmp_path: Path) -> None:
    make_env(
        tmp_path,
        "pkg",
        "1.0",
        {
            "pkg/__init__.py": "def serve():\n    from pkg import server\n    return server\n",
            "pkg/server.py": "",
        },
    )
    (tmp_path / "app.py").write_text("import pkg\n")
    verdict, detail, _ = judge(tmp_path, "pkg.server")
    assert verdict == "on_demand"
    assert "pkg imports it inside serve() (line 2)" in detail


def test_a_name_table_like_pygments_lexers_can_load_later(tmp_path: Path) -> None:
    make_env(
        tmp_path,
        "pygments",
        "2.19.2",
        {
            "pygments/__init__.py": "",
            "pygments/lexers/__init__.py": (
                "import importlib\nfrom pygments.lexers._mapping import LEXERS\n\n"
                "def find(name):\n    return importlib.import_module(LEXERS[name][0])\n"
            ),
            "pygments/lexers/_mapping.py": (
                "LEXERS = {\n    'AdlLexer': ('pygments.lexers.archetype', 'ADL'),\n}\n"
            ),
            "pygments/lexers/archetype.py": "",
        },
    )
    (tmp_path / "app.py").write_text("from pygments.lexers import find\n")
    verdict, detail, _ = judge(tmp_path, "pygments.lexers.archetype")
    assert verdict == "on_demand"
    assert "pygments.lexers._mapping names it in a string (line 2)" in detail


def test_entry_points_settings_and_computed_imports_can_load_later(tmp_path: Path) -> None:
    files = {"plug/__init__.py": "", "plug/hook.py": ""}
    make_env(tmp_path, "plug", "1.0", files, entry_points="[plug.plugins]\nhook = plug.hook:run\n")
    (tmp_path / "app.py").write_text("import plug\n")
    verdict, detail, _ = judge(tmp_path, "plug.hook")
    assert verdict == "on_demand" and "plug registers it as a plug.plugins entry point" in detail

    other = tmp_path / "other"
    other.mkdir()
    make_env(other, "plug", "1.0", files)
    (other / "app.py").write_text("import plug\n")
    (other / "settings.toml").write_text('[app]\nmiddleware = ["plug.hook"]\n')
    verdict, detail, _ = judge(other, "plug.hook")
    assert verdict == "on_demand" and "settings.toml:2 names it" in detail

    # A computed import is named but does not decide: its name comes from a literal or a
    # setting (both searched for above) or from input at run time.
    (other / "settings.toml").unlink()
    (other / "app.py").write_text(
        "import importlib, os\nimportlib.import_module(os.environ['M'])\n"
    )
    verdict, detail, _ = judge(other, "plug.hook")
    assert verdict == "not_loaded"
    assert "(app.py:2 imports a computed name; none of your files names it)" in detail

    (other / "app.py").write_text("import plug\n")
    assert judge(other, "plug.hook")[0] == "not_loaded"


def test_tests_of_the_project_do_not_count_as_its_code(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "app.py").write_text("import urwid\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_web.py").write_text("from urwid.display import web\n")
    assert judge(tmp_path, "urwid.display.web")[0] == "not_loaded"


def test_a_project_file_that_does_not_parse_leaves_it_unknown(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "app.py").write_text("import urwid\n")
    (tmp_path / "old.py").write_text("print 'python 2'\n")
    verdict, detail, _ = judge(tmp_path, "urwid.display.web")
    assert verdict == "unknown" and "old.py did not parse" in detail


# ---------------------------------------------------------------- the sources


class FakeNet:
    def __init__(self, answers: dict[str, object]) -> None:
        self.answers = answers
        self.calls: list[str] = []

    def __call__(self, url: str, headers: dict[str, str]) -> object:
        self.calls.append(url)
        return self.answers.get(url)


OSV = "https://api.osv.dev/v1/vulns/"
COMMIT = "https://github.com/urwid/urwid/commit/b79d9a96843a6f5950bb2bfab5d059bdc61c538b"
API_COMMIT = (
    "https://api.github.com/repos/urwid/urwid/commits/b79d9a96843a6f5950bb2bfab5d059bdc61c538b"
)


def osv(*urls: str) -> dict[str, object]:
    return {"references": [{"type": "WEB", "url": u} for u in urls]}


def test_references_are_cached_and_a_404_is_an_answer(tmp_path: Path) -> None:
    net = FakeNet({OSV + "GHSA-a": osv(COMMIT), OSV + "PYSEC-b": {fe.HTTP_STATUS: 404}})
    sources = fe.Sources(tmp_path, fetch=net, token="")
    assert sources.references(["GHSA-a"]) == [COMMIT]
    assert sources.references(["GHSA-a"]) == [COMMIT]
    assert net.calls.count(OSV + "GHSA-a") == 1
    assert sources.references(["PYSEC-b"]) == []
    assert sources.references(["CVE-down"]) is None


def test_ghsa_falls_back_to_githubs_advisory_api(tmp_path: Path) -> None:
    net = FakeNet({"https://api.github.com/advisories/GHSA-a": {"references": [COMMIT]}})
    assert fe.Sources(tmp_path, fetch=net, token="").references(["GHSA-a"]) == [COMMIT]


def test_commit_files_come_from_the_api_then_git_and_are_cached(tmp_path: Path) -> None:
    net = FakeNet({API_COMMIT: {"files": [{"filename": "urwid/display/web.py"}]}})
    git_calls: list[str] = []

    def git(url: str, sha: str) -> list[tuple[str, str]] | None:
        git_calls.append(sha)
        return [("modified", "urwid/display/web.py")]

    sources = fe.Sources(tmp_path, fetch=net, git=git, token="t")
    commit = fe.fix_commits([COMMIT])[0]
    assert sources.files(commit) == [("modified", "urwid/display/web.py")]
    assert git_calls == []
    # Rate limited: the next commit goes by git, and the answer is cached.
    limited = FakeNet({API_COMMIT: {fe.HTTP_STATUS: 403}})
    sources = fe.Sources(tmp_path / "c2", fetch=limited, git=git, token="")
    assert sources.files(commit) == [("modified", "urwid/display/web.py")]
    assert sources.api_refused and git_calls == [commit.sha]
    assert sources.files(commit) == [("modified", "urwid/display/web.py")]
    assert git_calls == [commit.sha]


# ----------------------------------------------------------------- per alert


def sources_for(tmp_path: Path, files: list[tuple[str, str]] | None, *refs: str) -> fe.Sources:
    net = FakeNet({OSV + "GHSA-cp25": osv(*refs)})
    # A cache of its own per call: each call answers differently.
    cache = tmp_path / f"cache{len(list(tmp_path.glob('cache*')))}"
    cache.mkdir()
    return fe.Sources(cache, fetch=net, git=lambda u, s: files, token="")


def evidence(
    tmp_path: Path, files: list[tuple[str, str]] | None, *refs: str, version: str = "3.0.3"
) -> fe.FixEvidence:
    env = fe.Environment(fe.site_dirs(tmp_path))
    analysis = fe.Analysis(tmp_path, env)
    return fe.evidence_for(
        "CVE-2026-103022",
        ["GHSA-cp25"],
        "urwid",
        version,
        sources_for(tmp_path, files, *refs),
        analysis,
        env,
    )


def test_urwid_alert_end_to_end(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "app.py").write_text("import urwid\n")
    changed = [
        ("modified", "urwid/display/web.py"),
        ("modified", "tests/test_web.py"),
        ("modified", "CHANGELOG.rst"),
    ]
    ev = evidence(tmp_path, changed, COMMIT)
    assert ev.verdict == "not_loaded"
    assert ev.files == ["urwid/display/web.py"]
    assert ev.modules == ["urwid.display.web"]
    assert ev.checked_version == "3.0.3"
    assert ev.commits == [COMMIT]
    assert ev.line().startswith("fix changes urwid/display/web.py: your code imports urwid")


def test_the_strongest_module_decides(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "app.py").write_text("import urwid\n")
    ev = evidence(
        tmp_path, [("modified", "urwid/display/web.py"), ("modified", "urwid/widget.py")], COMMIT
    )
    assert ev.verdict == "loaded"
    assert ev.chain == ["urwid", "urwid.widget"]


def test_cases_that_cannot_say(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "app.py").write_text("import urwid\n")
    assert evidence(tmp_path, None, COMMIT).verdict == "unavailable"
    assert evidence(tmp_path, [], "https://example.com").verdict == "no_commit"
    only_tests = evidence(tmp_path, [("modified", "tests/test_web.py")], COMMIT)
    assert (
        only_tests.verdict == "unknown" and "only tests, docs or build files" in only_tests.detail
    )
    missing = evidence(tmp_path, [("modified", "src/urwid/display/old.py")], COMMIT)
    assert missing.verdict == "unknown"
    assert "urwid 3.0.3 has no src/urwid/display/old.py" in missing.detail
    # A script of the repository (invoke tasks, a release helper) is not the package.
    script = evidence(tmp_path, [("modified", "tasks/release.py")], COMMIT)
    assert script.verdict == "unknown" and "no file that urwid 3.0.3 installs" in script.detail
    # A file the fix adds is not a module the installed version should have.
    added = evidence(
        tmp_path, [("added", "urwid/_guard.py"), ("modified", "urwid/display/web.py")], COMMIT
    )
    assert added.verdict == "not_loaded"
    other = evidence(tmp_path, [("modified", "urwid/display/web.py")], COMMIT, version="3.0.1")
    assert other.detail.endswith("(checked against the installed 3.0.3, not 3.0.1).")


def test_without_an_environment_the_files_are_still_shown(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import urwid\n")
    ev = fe.evidence_for(
        "CVE-2026-103022",
        ["GHSA-cp25"],
        "urwid",
        "3.0.3",
        sources_for(tmp_path, [("modified", "urwid/display/web.py")], COMMIT),
        None,
        None,
    )
    assert ev.verdict == "unknown"
    assert ev.files == ["urwid/display/web.py"]
    assert "no Python environment found for the project (run uv sync)" in ev.detail


def test_collect_covers_python_alerts_only_and_asks_ghsa_first(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "app.py").write_text("import urwid\n")

    def alert(cve: str, package: str, manager: str, aliases: list[str]) -> SimpleNamespace:
        vuln = SimpleNamespace(
            cve=cve, aliases=aliases, package=package, version="3.0.3", package_manager=manager
        )
        return SimpleNamespace(vuln=vuln)

    py = alert("PYSEC-1", "urwid", "", ["GHSA-cp25", "CVE-2026-103022"])
    js = alert("GHSA-js", "lodash", "npm", [])
    result = SimpleNamespace(package_manager="uv", results=[py, js])
    net = FakeNet({OSV + "GHSA-cp25": osv(COMMIT)})
    sources = fe.Sources(
        tmp_path / "cache",
        fetch=net,
        git=lambda u, s: [("modified", "urwid/display/web.py")],
        token="",
    )
    out = fe.collect(result, tmp_path, sources=sources)
    assert list(out) == [id(py)]
    assert out[id(py)].verdict == "not_loaded"
    assert net.calls[0] == OSV + "GHSA-cp25"
    assert fe.summary(out.values()) == (
        "Fix code of 1 Python alert: 1 not loaded by your imports. "
        "Evidence only: no alert was filtered."
    )


@pytest.mark.parametrize("sites_exist", [True, False])
def test_site_dirs_never_mixes_the_project_env_with_depquiets(
    tmp_path: Path, sites_exist: bool
) -> None:
    if sites_exist:
        site = urwid_env(tmp_path)
        assert fe.site_dirs(tmp_path) == [site]
    else:
        assert all(".venv" not in str(p) for p in fe.site_dirs(tmp_path))


def test_json_shape() -> None:
    ev = fe.FixEvidence("CVE-1", "not_loaded", "Detail.", ["u"], ["f.py"], ["f"], [], "1.0")
    assert json.loads(json.dumps(ev.to_dict()))["verdict"] == "not_loaded"


# ---------------------------------------------------------------------- CLI


def _scan(tmp_path: Path) -> object:
    from depquiet.models import ScanResult, Severity, TriageResult, Verdict, Vulnerability

    vuln = Vulnerability(
        cve="CVE-2026-103022",
        package="urwid",
        version="3.0.3",
        severity=Severity.MODERATE,
        title="urwid web display crash",
    )
    return ScanResult(
        project_path=str(tmp_path),
        package_manager="uv",
        total_dependencies=3,
        results=[TriageResult(vuln=vuln, verdict=Verdict.ACTION)],
    )


def _run_cli(tmp_path: Path, *extra: str, found: dict[str, fe.FixEvidence] | None = None) -> int:
    from unittest.mock import patch

    from depquiet.cli import main
    from depquiet.config import Config

    result = _scan(tmp_path)
    evidence = found if found is not None else {}

    def fake_collect(scan: object, project: Path) -> dict[int, fe.FixEvidence]:
        return {id(tr): evidence[tr.vuln.cve] for tr in scan.results if tr.vuln.cve in evidence}  # type: ignore[attr-defined]

    with (
        patch("depquiet.cli.scan", return_value=result),
        patch("depquiet.cli.load_config", return_value=Config()),
        patch("depquiet.cli.load_policy", return_value=None),
        patch("depquiet.cli.load_ignore", return_value=None),
        patch("depquiet.cli.collect_fix_evidence", side_effect=fake_collect),
    ):
        return main(["--path", str(tmp_path), "--offline", *extra])


NOT_LOADED = fe.FixEvidence(
    "CVE-2026-103022",
    "not_loaded",
    "your code imports urwid, which does not load urwid.display.web.",
    [COMMIT],
    ["urwid/display/web.py"],
    ["urwid.display.web"],
    [],
    "3.0.3",
)


def test_cli_prints_evidence_and_never_changes_the_verdict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("depquiet.cli._offline_blocks_fix_evidence", lambda merged: False)
    code = _run_cli(tmp_path, "--fix-evidence", found={"CVE-2026-103022": NOT_LOADED})
    out = capsys.readouterr().out
    assert code == 1  # still an action alert: evidence filters nothing
    assert (
        "🟢 fix changes urwid/display/web.py: your code imports urwid, which does not load "
        "urwid.display.web." in out
    )
    assert (
        "Fix code of 1 Python alert: 1 not loaded by your imports. "
        "Evidence only: no alert was filtered." in out
    )


def test_cli_json_carries_the_evidence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("depquiet.cli._offline_blocks_fix_evidence", lambda merged: False)
    _run_cli(tmp_path, "--fix-evidence", "--json", found={"CVE-2026-103022": NOT_LOADED})
    data = json.loads(capsys.readouterr().out)
    entry = data["results"][0]
    assert entry["verdict"] == "action"
    assert entry["fix_evidence"]["verdict"] == "not_loaded"
    assert entry["fix_evidence"]["files"] == ["urwid/display/web.py"]


def test_cli_offline_skips_with_a_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _run_cli(tmp_path, "--fix-evidence", found={"CVE-2026-103022": NOT_LOADED})
    captured = capsys.readouterr()
    assert "--fix-evidence needs network access; skipped (--offline)" in captured.err
    assert "fix changes" not in captured.out


# ------------------------------------------------- a fresh clone, no .venv


def _urwid_alert() -> tuple[SimpleNamespace, SimpleNamespace]:
    vuln = SimpleNamespace(
        cve="CVE-2026-103022",
        aliases=["GHSA-cp25"],
        package="urwid",
        version="3.0.3",
        package_manager="",
    )
    tr = SimpleNamespace(vuln=vuln)
    return tr, SimpleNamespace(package_manager="uv", results=[tr])


def _fresh_sources(tmp_path: Path) -> fe.Sources:
    return fe.Sources(
        tmp_path / "cache",
        fetch=FakeNet({OSV + "GHSA-cp25": osv(COMMIT)}),
        git=lambda u, s: [("modified", "urwid/display/web.py")],
        token="",
    )


def test_a_uv_project_without_venv_gets_a_temporary_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "clone"
    project.mkdir()
    (project / "uv.lock").write_text("version = 1\n")
    (project / "app.py").write_text("import urwid\n")
    synced: list[Path] = []

    def sync(where: Path, target: Path) -> str | None:
        synced.append(target)
        urwid_env(target.parent)  # builds <target.parent>/.venv/...
        (target.parent / ".venv").rename(target)
        return None

    tr, result = _urwid_alert()
    out = fe.collect(result, project, sources=_fresh_sources(tmp_path), sync=sync)
    assert out[id(tr)].verdict == "not_loaded"
    assert len(synced) == 1 and not synced[0].exists()  # removed afterwards
    assert not (project / ".venv").exists()  # the project's folder is untouched
    assert "syncing a temporary one from uv.lock" in capsys.readouterr().err


def test_a_failed_sync_never_falls_back_to_depquiets_own_packages(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "clone"
    project.mkdir()
    (project / "uv.lock").write_text("version = 1\n")
    (project / "app.py").write_text("import urwid\n")
    tr, result = _urwid_alert()
    out = fe.collect(
        result, project, sources=_fresh_sources(tmp_path), sync=lambda p, t: "no network"
    )
    assert out[id(tr)].verdict == "unknown"
    assert "no Python environment found" in out[id(tr)].detail
    assert "that sync failed (no network)" in capsys.readouterr().err


def test_an_existing_venv_is_used_as_is(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    (tmp_path / "uv.lock").write_text("version = 1\n")
    (tmp_path / "app.py").write_text("import urwid\n")

    def sync(where: Path, target: Path) -> str | None:
        raise AssertionError("no sync with a .venv present")

    tr, result = _urwid_alert()
    out = fe.collect(result, tmp_path, sources=_fresh_sources(tmp_path), sync=sync)
    assert out[id(tr)].verdict == "not_loaded"


# ------------------------------------------------ pull request and dashboard


def _evidenced_scan(tmp_path: Path) -> object:
    from depquiet.models import Verdict

    result = _scan(tmp_path)
    tr = result.results[0]  # type: ignore[attr-defined]
    tr.fix_evidence = NOT_LOADED
    loaded = fe.FixEvidence(
        "CVE-2026-0001",
        "loaded",
        "importing ldap3 loads it (ldap3 → pyasn1.codec.ber.decoder); "
        "proxyauth.py:5 imports ldap3.",
        [],
        ["pyasn1/codec/ber/decoder.py"],
    )
    from depquiet.models import Severity, TriageResult, Vulnerability

    other = TriageResult(
        vuln=Vulnerability(
            cve="CVE-2026-0001", package="pyasn1", version="0.6.1", severity=Severity.HIGH
        ),
        verdict=Verdict.ACTION,
    )
    other.fix_evidence = loaded
    hidden = TriageResult(
        vuln=Vulnerability(
            cve="CVE-2026-0002", package="filelock", version="3.0", severity=Severity.LOW
        ),
        verdict=Verdict.FILTERED,
    )
    hidden.fix_evidence = NOT_LOADED
    result.results += [other, hidden]  # type: ignore[attr-defined]
    return result


def test_markdown_section_lists_open_alerts_loaded_first(tmp_path: Path) -> None:
    lines = fe.markdown(_evidenced_scan(tmp_path).results)  # type: ignore[attr-defined]
    text = "\n".join(lines)
    assert "### Is the fixed code loaded?" in text
    assert "Evidence only: it changes no verdict." in text
    rows = [line for line in lines if line.startswith("| 🔴") or line.startswith("| 🟢")]
    assert rows[0].startswith("| 🔴 | `pyasn1` | CVE-2026-0001 | `pyasn1/codec/ber/decoder.py`:")
    assert rows[1].startswith("| 🟢 | `urwid` | CVE-2026-103022 | `urwid/display/web.py`:")
    assert "filelock" not in text  # filtered alerts stay in the JSON only
    assert fe.markdown([]) == []


def test_pull_request_and_dashboard_carry_the_section(tmp_path: Path) -> None:
    from depquiet.dashboard import dashboard_markdown
    from depquiet.fixplan import FixPlan, fix_plan_markdown

    result = _evidenced_scan(tmp_path)
    plan = FixPlan(status="verified")
    body = fix_plan_markdown(plan, result)  # type: ignore[arg-type]
    assert body.index("### Is the fixed code loaded?") < body.index("### Before merging")
    assert "### Is the fixed code loaded?" in dashboard_markdown(result, None)  # type: ignore[arg-type]


def test_an_entry_point_counts_only_when_its_plugins_can_be_loaded(tmp_path: Path) -> None:
    # virtualenv registers its own modules as plugins; nothing loads virtualenv here.
    make_env(
        tmp_path,
        "virtualenv",
        "21.0",
        {"virtualenv/__init__.py": "", "virtualenv/create/venv.py": ""},
        entry_points=(
            "[console_scripts]\nvirtualenv = virtualenv.create.venv:main\n\n"
            "[virtualenv.create]\nvenv = virtualenv.create.venv:Venv\n"
        ),
    )
    (tmp_path / "app.py").write_text("import json\n")
    assert judge(tmp_path, "virtualenv.create.venv")[0] == "not_loaded"
    # Code that names the group is loaded: the plugin can load.
    (tmp_path / "app.py").write_text(
        "from importlib.metadata import entry_points\n"
        "plugins = entry_points(group='virtualenv.create')\n"
    )
    assert judge(tmp_path, "virtualenv.create.venv")[0] == "on_demand"


def test_compiled_modules_are_read_for_the_name_they_import(tmp_path: Path) -> None:
    files = {"pil/__init__.py": "from pil import _imaging\n", "pil/tiff.py": "", "pil/jpeg.py": ""}
    make_env(tmp_path, "pil", "1.0", files)
    site = fe.site_dirs(tmp_path)[0]
    (site / "pil" / "_imaging.cpython-312-x86_64-linux-gnu.so").write_bytes(
        b"\x7fELF...\x00PyImport_ImportModule\x00pil.jpeg\x00"
    )
    (tmp_path / "app.py").write_text("import pil\n")
    assert judge(tmp_path, "pil.tiff")[0] == "not_loaded"
    verdict, detail, _ = judge(tmp_path, "pil.jpeg")
    assert verdict == "on_demand" and "the compiled pil._imaging names it" in detail


def test_an_unused_package_is_not_loaded_whatever_the_fix_changed(tmp_path: Path) -> None:
    urwid_env(tmp_path)
    make_env(
        tmp_path / "x", "filelock", "3.25.0", {"filelock/__init__.py": "", "filelock/_api.py": ""}
    )
    site = fe.site_dirs(tmp_path)[0]
    other = fe.site_dirs(tmp_path / "x")[0]
    for item in other.iterdir():
        item.rename(site / item.name)
    (tmp_path / "app.py").write_text("import urwid\n")
    env = fe.Environment(fe.site_dirs(tmp_path))
    analysis = fe.Analysis(tmp_path, env)
    net = FakeNet({OSV + "GHSA-f": osv("https://github.com/tox-dev/filelock/commit/" + "a" * 40)})
    changed = [("modified", "src/filelock/_read_write.py"), ("modified", "src/filelock/_api.c")]
    sources = fe.Sources(tmp_path / "cache", fetch=net, git=lambda u, s: changed, token="")
    ev = fe.evidence_for("CVE-f", ["GHSA-f"], "filelock", "3.25.0", sources, analysis, env)
    assert ev.verdict == "not_loaded"
    assert "does not import filelock, and nothing it loads imports filelock" in ev.detail


def test_a_computed_loader_reaches_the_names_its_package_lists(tmp_path: Path) -> None:
    # Pillow's shape: the plugin names live in PIL/__init__.py, the computed
    # import in PIL/Image.py, and a plugin imports a helper module.
    make_env(
        tmp_path,
        "pillow",
        "12.0",
        {
            "PIL/__init__.py": "_plugins = ['DcxImagePlugin', 'PdfImagePlugin']\n",
            "PIL/Image.py": (
                "from PIL import _plugins\n\n"
                "def init():\n"
                "    for plugin in _plugins:\n"
                "        __import__(f'PIL.{plugin}')\n"
            ),
            "PIL/DcxImagePlugin.py": "",
            "PIL/PdfImagePlugin.py": "from PIL import PdfParser\n",
            "PIL/PdfParser.py": "",
            "PIL/TarIO.py": "",
        },
    )
    (tmp_path / "app.py").write_text("from PIL import Image\n")
    verdict, detail, _ = judge(tmp_path, "PIL.DcxImagePlugin")
    assert verdict == "on_demand"
    assert "PIL.Image imports modules by a computed name in init() (line 5)" in detail
    verdict, detail, chain = judge(tmp_path, "PIL.PdfParser")
    assert verdict == "on_demand"
    assert chain[-2:] == ["PIL.PdfImagePlugin", "PIL.PdfParser"]
    assert judge(tmp_path, "PIL.TarIO")[0] == "not_loaded"


def test_a_package_the_project_runs_as_a_command_is_named(tmp_path: Path) -> None:
    make_env(
        tmp_path, "virtualenv", "21.0", {"virtualenv/__init__.py": "", "virtualenv/run.py": ""}
    )
    (tmp_path / "app.py").write_text(
        "import subprocess\n\nsubprocess.run(['python', '-m', 'virtualenv', 'env'])\n"
    )
    verdict, detail, _ = judge(tmp_path, "virtualenv.run")
    assert verdict == "not_loaded"
    assert "app.py:3 mentions virtualenv, and running it as a command is not an import" in detail


def test_identifiers_a_package_defines_can_name_a_computed_import(tmp_path: Path) -> None:
    # dnspython's shape: get_rdata_class() builds dns.rdtypes.IN.<NAME> from the
    # enum member names in dns/rdatatype.py, never from a string.
    make_env(
        tmp_path,
        "dnspython",
        "2.7.0",
        {
            "dns/__init__.py": "",
            "dns/rdatatype.py": (
                "import enum\n\nclass RdataType(enum.IntEnum):\n    A = 1\n    WKS = 11\n"
            ),
            "dns/rdata.py": (
                "from importlib import import_module\nimport dns.rdatatype\n\n"
                "def get_rdata_class(rdtype):\n"
                "    text = dns.rdatatype.RdataType(rdtype).name\n"
                "    return import_module('.'.join(['dns.rdtypes.IN', text]))\n"
            ),
            "dns/resolver.py": "import dns.rdata\n",
            "dns/rdtypes/__init__.py": "",
            "dns/rdtypes/IN/__init__.py": "",
            "dns/rdtypes/IN/WKS.py": "",
            "dns/rdtypes/IN/NSAP.py": "",
        },
    )
    (tmp_path / "app.py").write_text("import dns.resolver\n")
    verdict, detail, _ = judge(tmp_path, "dns.rdtypes.IN.WKS")
    assert verdict == "on_demand"
    assert "dns.rdata imports modules by a computed name (line 6)" in detail
    assert judge(tmp_path, "dns.rdtypes.IN.NSAP")[0] == "not_loaded"  # named nowhere
