"""go.sum keeps every module version the build looked at; the build uses go.mod's."""

from __future__ import annotations

from pathlib import Path

from depquiet.parsers.osv import _parse_go_sum

GO_SUM = """\
github.com/go-chi/chi/v5 v5.0.7/go.mod h1:A=
github.com/go-chi/chi/v5 v5.2.1 h1:B=
github.com/go-chi/chi/v5 v5.2.1/go.mod h1:B=
github.com/go-chi/chi/v5 v5.3.0 h1:C=
github.com/go-chi/chi/v5 v5.3.0/go.mod h1:C=
golang.org/x/net v0.20.0/go.mod h1:D=
golang.org/x/net v0.33.0 h1:E=
golang.org/x/net v0.33.0/go.mod h1:E=
github.com/acme/local v1.0.0 h1:F=
github.com/acme/old v1.1.0 h1:G=
github.com/acme/old v1.2.0 h1:H=
github.com/acme/fork v2.0.0 h1:I=
"""

GO_MOD = """\
module example.com/app

go 1.22

require github.com/go-chi/chi/v5 v5.3.0

require (
\tgolang.org/x/net v0.33.0 // indirect
\tgithub.com/acme/local v1.0.0
\tgithub.com/acme/upstream v1.0.0
)

replace github.com/acme/local => ../local

replace (
\tgithub.com/acme/upstream => github.com/acme/fork v2.0.0
)
"""


def test_go_mod_decides_the_versions(tmp_path: Path) -> None:
    (tmp_path / "go.sum").write_text(GO_SUM)
    (tmp_path / "go.mod").write_text(GO_MOD)
    got = {m: v for m, v, _ in _parse_go_sum(tmp_path / "go.sum")}
    assert got["github.com/go-chi/chi/v5"] == "5.3.0"  # not 5.0.7 or 5.2.1
    assert got["golang.org/x/net"] == "0.33.0"  # the /go.mod-only 0.20.0 is never built
    assert "github.com/acme/local" not in got  # replaced by a local directory
    assert got["github.com/acme/fork"] == "2.0.0"  # replaced by another module
    assert "github.com/acme/upstream" not in got
    assert "github.com/acme/old" not in got  # go 1.22: not in go.mod, so not built


def test_without_go_mod_the_highest_code_version_counts(tmp_path: Path) -> None:
    (tmp_path / "go.sum").write_text(GO_SUM)
    got = {m: v for m, v, _ in _parse_go_sum(tmp_path / "go.sum")}
    assert got["github.com/go-chi/chi/v5"] == "5.3.0"
    assert got["golang.org/x/net"] == "0.33.0"
    assert sum(1 for m, _, _ in _parse_go_sum(tmp_path / "go.sum") if m.endswith("chi/v5")) == 1


def test_an_old_go_mod_leaves_unnamed_modules_at_their_go_sum_version(tmp_path: Path) -> None:
    (tmp_path / "go.sum").write_text(GO_SUM)
    (tmp_path / "go.mod").write_text(GO_MOD.replace("go 1.22", "go 1.16"))
    got = {m: v for m, v, _ in _parse_go_sum(tmp_path / "go.sum")}
    assert got["github.com/acme/old"] == "1.2.0"  # before 1.17 go.mod may omit indirect ones
    assert got["github.com/go-chi/chi/v5"] == "5.3.0"
