# Supported inputs

The scanners, lockfiles and SBOMs depquiet reads.

depquiet reads the dependency alerts of these scanners, natively or through SARIF:

| Scanner | Format | Input method |
|---|---|---|
| **None (standalone)** | **Lockfiles** | **`depquiet` (auto-detects lockfiles, queries OSV.dev)** |
| npm audit | JSON | `npm audit --json \| depquiet --stdin` |
| pnpm audit | JSON | `depquiet` in a project with `pnpm-lock.yaml`, or `pnpm audit --json \| depquiet --stdin` |
| pip-audit | JSON | `pip-audit --format json \| depquiet --stdin` |
| uv audit (uv 0.13+) | JSON | `depquiet --scanner uv`, or `uv audit --frozen --output-format json \| depquiet --stdin` |
| Trivy | JSON or SARIF | `trivy fs --format json . \| depquiet --stdin` |
| Grype | JSON | `grype dir:. -o json \| depquiet --stdin` |
| govulncheck | JSON | `govulncheck -format json ./... \| depquiet --stdin` |
| Snyk | JSON | `snyk test --json \| depquiet --stdin` |
| Dependabot | API JSON | `gh api /repos/O/R/dependabot/alerts --paginate \| depquiet --stdin` |
| **Any SARIF dependency scanner** | **SARIF v2.1.0** | `<scanner> --sarif \| depquiet --stdin` |
| **CycloneDX SBOM** | **JSON** | `depquiet --from-sbom vendor.cdx.json` |
| **SPDX SBOM** | **JSON** | `depquiet --from-sbom vendor.spdx.json` |

## A project without a lockfile

Without a lockfile nobody can say which versions you get, so a scan stops with exit code 2 and says how to
write one, for example `npm install --package-lock-only --ignore-scripts`. In a folder of a repository with
many, it says where the lockfile is.

If the project has something else that a scan can read, such as a `requirements.txt` next to that
`package.json`, the scan goes on, names the file that it left out, and does not call the project clean. The
same when a project has two lockfiles of JavaScript, such as `package-lock.json` and `bun.lock`: `npm audit`
reads the first one only. Up to 0.128.0 it said nothing.

The SARIF parser reads dependency findings from Trivy, Grype, Snyk and other tools that emit
SARIF v2.1.0: CVE, package name, severity (CVSS or level-based) and fix version come from the
standard SARIF fields and common scanner-specific properties. A result that names no package
is a code finding (CodeQL, Semgrep and other static analysis): depquiet does not triage it and
says how many it left out, and a SARIF file with only code findings is reported as not scanned,
never as clean.

## govulncheck

govulncheck (golang.org/x/vuln) follows imports and calls through the whole Go build, which
depquiet's own import scan does not, so for its findings depquiet uses govulncheck's result
in place of its own:

| govulncheck found | Scan level | depquiet |
|---|---|---|
| a call to a vulnerable function | symbol (the default) | action, with the call path from your code |
| the vulnerable package imported, no call | symbol | review: calls through reflection, `unsafe` or `linkname` are outside its analysis |
| the vulnerable package imported | package (`-scan package`) | triaged as usual; calls were not checked |
| the module required, no vulnerable package imported | symbol or package | filtered as unreachable: Go links statically and loads no package by name |
| the module required | module (`-scan module`) | triaged as usual; imports were not checked |

depquiet only claims what the scan level checked: a package-level report is never read as
"not called", a module-level one never as "not imported". A report that names no scan level
is read as package level. In binary mode (`-mode binary`) the
findings say what the binary contains. A "not imported" result holds for the packages,
platform and build tags govulncheck analyzed: run it on `./...`, and once per `GOOS` you ship.

The Go vulnerability database gives no severity, so these findings carry none (`--fail-on`
counts an unknown severity as meeting any threshold). A vulnerability in `stdlib` or
`toolchain` is fixed by a newer Go release, which the finding names.

## npm component evidence

For npm audit input, JSON keeps the legacy `version` value and identifies it as
`version_kind: advisory_range`. Separate `components` record exact lockfile
versions, node locations, source hashes and stable instance IDs. Each candidate
has its own `range_match`; npm's package-level node list is not a per-advisory
affected-version list. Unknown or partial resolution remains explicit.

CycloneDX, SPDX and OpenVEX use those component identities instead of presenting
an advisory range as a component version. No lockfile resolution claims an
observed installation or product impact. See [npm component evidence](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/npm-component-evidence.md)
for the JSON contract, matching limits and export behavior. Explicitly scoped
reports support [instance baselines and diffs](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/instance-baselines.md);
unscoped legacy reports retain their existing identities.

## Standalone scanning with OSV.dev

Lockfiles that no native scanner reads are looked up in [OSV.dev](https://osv.dev), Google's open, free vulnerability database. Just run `depquiet` in any project with a lockfile:

| Lockfile | Ecosystem |
|---|---|
| `package-lock.json` / `yarn.lock` (Yarn 1 and Berry) / `pnpm-lock.yaml` (v5 to v9) / `bun.lock` | npm |
| `uv.lock` / `poetry.lock` / `requirements.txt` / `Pipfile.lock` | PyPI |
| `go.sum` | Go (the modules the `go.mod` beside it requires, at those versions) |
| `Cargo.lock` | crates.io |
| `pubspec.lock` | Pub (Dart/Flutter) |
| `Gemfile.lock` | RubyGems |
| `composer.lock` | Packagist (PHP) |
| `packages.lock.json` | NuGet (C#) |
| `gradle.lockfile` | Maven (Gradle) |

A project with several ecosystems is scanned for all of them in one run: `npm audit` for
`package-lock.json`, `pip-audit` for Python, and OSV.dev for the rest. If a part could not be
scanned, the report names it and does not call the project clean (`"partial": true` in the JSON).
Up to 0.114 a `composer.lock`, `Gemfile.lock`, `go.sum`, `Cargo.lock` or another of these next to
npm or Python dependencies was left out without a word, and so was a `yarn.lock` next to Python.

A package that comes from git, a URL, a file or a folder is compared by the version number the lockfile
gives. A fork in `go.mod`, a branch in `composer.lock` or a commit in `requirements.txt` has none. If it is on
GitHub, its code is compared with the fix of each advisory. What that does not settle is listed as not checked
([What could not be checked](not-checked.md)).

A PHP application can be installed under another name than the one its advisories use, or not be in
its lockfile at all. depquiet looks those up too: [PHP applications](applications.md).

Multiple lockfiles in the same project are merged and deduplicated. OSV.dev queries
are batched in groups of up to 1000 packages, then each distinct advisory is fetched
for its severity, CVE aliases and fixed versions. All pages and advisory lookups must
succeed before the scan is considered complete, and a lockfile that cannot be parsed stops
the scan instead of being left out of it. Use `--offline` to skip OSV.dev queries.

Whatever scanner runs, OSV.dev is also asked which of the locked npm and Python releases are known
malware, the ones in development requirement files included: `npm audit` does not have them all and
`pip-audit` skips what PyPI removed ([Malware](malware.md)).

A project with `pnpm-lock.yaml` is audited with `pnpm audit` when pnpm is installed, and
through OSV.dev otherwise. A Yarn project is scanned from `yarn.lock` through OSV.dev:
`npm audit` cannot read that file.

A Bun project is scanned from `bun.lock` through OSV.dev too, with its workspaces, aliases and packages from
git or a URL. We compared it with `bun audit` of Bun 1.4.4 on the lockfiles of nine public projects, from 42 to
2,565 releases (26 December 2026): none of its 981 alerts was missing, and nothing that `bun audit --prod` reports
was marked as development only. `bun.lockb`, the binary lockfile from before Bun 1.2, is not read: the scan says how to
write the new one. Up to 0.128.0 a `bun.lock` next to Python or other dependencies was left out without a word:
the report could say "No vulnerabilities found" of the rest.

A Python project without `uv.lock` or `poetry.lock` is audited from its requirement files:
`requirements*.txt` at the root and `requirements/*.txt`. Files named for tooling
(`requirements-dev.txt`, `requirements/test.txt`, `docs.txt`) are left out unless they are
the only ones. A compiled file (`pip-compile`, `uv pip compile`, hashes) is audited as
written, with no resolver run. Any other `requirements.txt` is resolved by pip, so the
packages it pulls in are audited too; when pip cannot resolve it, the exact versions it
lists are audited instead, and the report names the lines that have no exact version.
Every file left out, and every partial audit, is stated in the report.
