# Security Policy

## Supported versions

depquiet is pre-1.0. Security fixes go into the latest 0.x release only, so upgrade to the
newest version before reporting.

Past problems, with the releases they affect, are in the
[published advisories](https://github.com/samuelrojas-dev/depquiet/security/advisories) and in the
[changelog](CHANGELOG.md) under *Security*.

## Reporting a vulnerability

Please report it privately. **Do not open a public issue.**

Email **sarojas123@icloud.com** with:

1. a description of the vulnerability
2. steps to reproduce
3. the potential impact
4. a suggested fix, if you have one

You will receive an acknowledgment within 48 hours and a detailed response within
5 business days.

A missed vulnerability (an alert depquiet filters that it should have kept) is a security
bug too. Those can be reported in a public issue with a minimal reproduction.

## What depquiet runs

Reading the project is text only: manifests, lockfiles and source files are parsed, never
imported or executed. Some modes do start other programs, and some of those can run code
from the project or its dependencies:

| Mode | Runs | Can run project or dependency code? |
|---|---|---|
| Scan of a uv/poetry lockfile or pinned requirements | `pip-audit --no-deps --disable-pip` on the pins | No |
| Scan of unpinned requirements | `pip-audit -r`, which resolves them in a temporary environment | Yes: building an sdist runs its build code |
| Scan of a `pyproject.toml` with no lockfile | `pip-audit <project>`, which builds and installs the project | Yes: the project's build backend |
| npm scan | `npm audit --json` | No |
| `--check-fixes`, `--fix-plan` | `uv lock --dry-run` (on a temporary copy for `--fix-plan`) | Yes: uv can run build hooks |
| `--fix-plan --apply`, the Action's `fix-pr` | `uv lock --upgrade-package` on the project | Yes: uv can run build hooks |
| `--fix-plan` on a Poetry project (also with `--apply`, `fix-pr`) | `poetry update --lock`, on temporary copies and then on the project | Yes: Poetry can build a package to read its metadata |
| `--fix` | `uv lock --upgrade-package`, or `npm install pkg@version` for a package the project already gets from npm; nothing for other ecosystems | Yes: npm 11 and older run install scripts; npm 12 only the ones you allow |
| `depquiet history` | `git log`, `git cat-file` and other commands that read the repository; in a partial clone, `git fetch` for the old lockfiles it lacks | No |
| Any scan of a git clone | `git remote get-url origin` and, for a [known application](docs/applications.md), `git describe --tags` | No |
| Any scan of a project that takes a package from GitHub | `git fetch`, `diff`, `diff-tree` and `log` in empty temporary folders, to list the files of that package's releases ([why](docs/not-checked.md)). Nothing is checked out or run | No |

Run those modes on code you trust, as you would `pip install` or `npm install`. In CI,
treat a pull request from a fork accordingly; the Action's `fix-pr` refuses to run on pull
request events, because that step holds a token that can push. `--stdin` and `--from-sbom` read a report you
produced and start no scanner.

## What depquiet sends over the network

Only package names, versions and advisory or CVE ids, the public or private address of a
package that your project takes from GitHub, and, for `depquiet names`, the domains that your
files use. Never source code. `--offline` turns off every
request depquiet makes itself:

| Endpoint | When | What is sent |
|---|---|---|
| `api.first.org` (EPSS) | by default | CVE ids |
| `www.cisa.gov` (KEV catalog) | `--kev` | nothing (the catalog is downloaded) |
| `api.osv.dev` | every scan of npm or Python dependencies, to find [known malware](docs/malware.md); lockfiles that depquiet looks up itself; `depquiet history`; advisories reported without a CVE id (npm audit); [the release that a report is going to name](docs/triage.md#the-release-it-tells-you-to-take); a [known PHP application](docs/applications.md) | names and versions of the locked packages, private ones included; for `history`, the names in every past lockfile, and versions only of packages that ever had a malicious release; advisory ids; the application's public name and version |
| `registry.npmjs.org`, `pypi.org` | a release is reported as malware | the name and version of that release |
| `github.com`, `raw.githubusercontent.com` | a package comes from GitHub, as a fork or a commit, and an advisory names it: [its code is compared with the fix](docs/not-checked.md) | the address of that repository, its commit, and the paths of the files that the fix changed |
| `pypi.org` | `--license` | package names and versions |
| `pypi.org`, `registry.npmjs.org`, `api.osv.dev`, `github.com`, `codeload.github.com` | only `depquiet names` | the names that your files ask for, private ones included, and the addresses of GitHub in your install commands, workflows and hooks, or in the list of `--catalog` |
| DNS, `data.iana.org` and the registry of each domain (RDAP) | only `depquiet names` | the hosts and the domains of the addresses that your install commands, your settings and your code use, except the best known ones; it opens no page of them |
| `api.github.com` | only `--fix-evidence`, `--range-check`, `--dependabot-check`, `depquiet org` and, with a token, `depquiet names` | the repositories, commits, advisories and accounts that it asks about; your token, when there is one in `GITHUB_TOKEN`, `GH_TOKEN` or `DEPQUIET_GITHUB_TOKEN` |

The scanners depquiet starts (pip-audit, npm, uv, Trivy) reach their own registries and
advisory databases.

## Trusted inputs

depquiet obeys the files in the project it scans: `.depquiet.yaml`, `.depquiet-ignore`,
`.depquiet-policy.yaml`, and any template directory they name. A custom template without
conditions, an ignore entry or a policy rule can dismiss any alert. That is their purpose.
A change to those files can therefore hide an alert from CI, so review it like code (a
`CODEOWNERS` entry for them is a good idea). An unreadable rule is skipped with a warning,
never widened, and an expired or unreadable ignore date counts as expired.

The built-in templates never dismiss on their own: they add a note to an alert kept for
review. Audit JSON is parsed with the standard library `json` module, with no `eval` or
dynamic execution.

## Dependencies

depquiet has **no runtime dependencies** beyond the Python standard library. Its release
workflow publishes to PyPI with Trusted Publishing (no stored token). The Action
(`action.yml`) and the release workflow pin third-party actions to commit SHAs, kept up to
date by Dependabot.
