# Vulnerable programs inside a package

`npm install deno` installs the Deno runtime. Deno's advisories name one package: the `deno` crate
on crates.io. npm's `deno` is another package to a scanner, so `npm audit` answers "found 0
vulnerabilities" for `deno` 2.5.0, a release with 16 known ones, one of them critical. The PyPI
package `deno` has the same problem with pip-audit.

It happens whenever a program is published in one registry and installed from another. Every scan
checks your lockfiles against a list of 17 such packages, offline:

```text
Vulnerable programs inside a package you lock (1): the advisories name the program in another registry only, so npm audit and pip-audit do not report them.
   @microsoft/kiota 1.30.0 (npm) installs Microsoft Kiota 1.30.0: 13 known vulnerabilities (2 critical, 9 high, 1 moderate, 1 low). Upgrade to 1.35.0.
      GHSA-4jwf-m4wg-8p66 (critical) names Microsoft.OpenApi.Kiota (NuGet): Microsoft Kiota: Path/URL injection into generated Copilot plugin manifest via x-ai-* extensions.
      ...
```

`--json` lists every advisory under `advisory_corrections`, with `"kind": "bundled_program"`, the
`program` and what the advisory `named`. `depquiet org` reports them too, and
`--no-corrections` skips them.

As of 2026-12-23: 60 advisories, 8 of them critical, over 956 releases.

| Package | Program | Advisories name | Advisories | Critical | Releases |
|---|---|---|---|---|---|
| `deno` (npm) | Deno | crates.io | 23 | 1 | 86 |
| `deno` (PyPI) | Deno | crates.io | 17 | 1 | 33 |
| `@microsoft/kiota` (npm) | Microsoft Kiota | NuGet | 13 | 2 | 25 |
| `@jdxcode/mise` (npm) | mise | crates.io | 6 | 1 | 496 |
| `mise` (npm) | mise | crates.io | 4 | 0 | 24 |
| `pinchtab` (npm) | PinchTab | Go | 7 | 0 | 10 |
| `dagu` (npm) | Dagu | Go | 2 | 2 | 20 |
| `@dagu-org/dagu` (npm) | Dagu | Go | 2 | 2 | 22 |
| `@dagucloud/dagu` (npm) | Dagu | Go | 1 | 0 | 34 |
| `devspace` (npm) | DevSpace | Go | 1 | 1 | 89 |
| `deepseek-tui` (npm) | DeepSeek TUI | crates.io | 2 | 1 | 41 |
| `@eat-pray-ai/yutu` (npm) | yutu | Go | 1 | 0 | 5 |
| `genieacs-mcp` (npm) | genieacs-mcp | Go | 1 | 0 | 7 |
| `@safedep/gryph` (npm) | Gryph | Go | 1 | 0 | 23 |
| `microsandbox` (npm) | microsandbox | crates.io | 1 | 0 | 23 |
| `microsandbox` (PyPI) | microsandbox | crates.io | 1 | 0 | 16 |
| `sccache` (PyPI) | sccache | crates.io | 1 | 0 | 2 |

These are past releases: none of these advisories covers the current release of a package here,
except for `dagu` and `@dagu-org/dagu`, which are deprecated in favor of `@dagucloud/dagu`.

## How the list is built

The packages were found by looking for npm and PyPI packages that share a repository with a
reviewed advisory that does not name them, and then reading what each one installs. Most were not
the same program and were left out: npm's `esm.sh` is a command-line tool and the advisories are
about the server, `kubepi-cli` is a client written in TypeScript, `@maximhq/bifrost` downloads
whatever version is current, and `cloakbrowser` is a separate port.

[`corrections/bundled_programs.py`](../corrections/bundled_programs.py) then checks every release,
without running any of it:

1. The release installs the program with the same version number. For `deno` or `mise`, the
   package holding the executable has that release. For Kiota, the package names the version it
   downloads. For the ones that download from GitHub, the script says so and the tag exists. For
   PyPI, the wheel holds the executable. npm's `mise` 3.0.0 is an old library of someone else, and
   PyPI's `deno` 0.0.2 holds Deno 2.3.5: neither is reported.
2. The advisory's range covers it, read with the bound GitHub keeps beside the range. When an
   advisory gives the program two names with different ranges, both have to cover the release.
3. Neither the advisory nor another one for the same CVE names the package, and OSV.dev has no
   record of it for the package.

`npm audit` and PyPI's vulnerability data were asked about all 956 releases on December 23, 2026:
none of these advisories came back. Dependabot reads the same GitHub advisories, but it was not
tested. A scanner that opens executables may find some of them.

A program being vulnerable does not mean your project uses the part that is. Read the advisory.

The [bundled programs workflow](../.github/workflows/bundled-programs.yml) rebuilds the list every
week and fails when it changes.
