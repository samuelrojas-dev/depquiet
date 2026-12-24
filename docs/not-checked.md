# What could not be checked

An advisory names the releases of a package on a registry. A project can also take a package from git, from
a URL, from a branch or from a fork, and then there may be no release to compare. A scanner that says
nothing about those looks the same as one that found nothing.

So depquiet lists what it could not check, with the advisories to read, and ends every scan with three
counts:

```
🔴 ACTION REQUIRED: 1 alert
   • golang.org/x/oauth2  1 alert  FIX: update to 0.27.0
     CVE-2025-22868

❔ NOT CHECKED: 1 package, with no release to compare
   • github.com/cloudflare/circl  high
     go.mod builds the fork example.org/me/circl v0.0.0-20230904120000-0123456789ab, a commit of
     2023-09-04, instead. It may lack the fix of 3 advisories: GHSA-q9hv-hpm4-hj6x,
     GHSA-2x5j-vhc8-9cwm, GHSA-9763-4f94-gfch

Total: 1 alert — 1 actionable
4 locked packages: 1 with alerts, 2 without, 1 not checked
```

A project with one of these is never called clean. The exit code does not change, because nobody knows yet
whether there is a problem.

It is not rare. Of 1,704 popular projects with a lockfile, 434 take at least one package from outside a registry,
and in 16 it may lack the fix of a known vulnerability ([the study](../research/2026-12-not-checked/README.md)).

## A package with a version number is compared

Lockfiles give a version number for most packages that come from git, a URL, a file or a folder. depquiet
compares that number, as `npm audit` and `uv audit` do, and says where the package comes from:

```
   • jinja2  4 alerts  FIX: update to 3.1.6
     from git, github.com/pallets/jinja at d9de4bb215fd: update it there
```

- **A fork can have the fix and keep the old number.** When the repository is not the one that the registry
  names for the package, the alert goes to REVIEW.
- **Malware does not count here.** It is in a release on the registry, not in a repository of that name.
- The project's own code is left out: workspace members, `link:`, `-e .`, a folder with no version number in
  `uv.lock`, and in `go.mod` a folder with a module of the same owner or the one that the project is in.

## A package without one is listed, if an advisory may be about it

| | What the lockfile gives | Listed for |
|---|---|---|
| `go.mod` | A fork with a tag, `v9.6.1-fork.1` | The advisories that cover 9.6.1 |
| `go.mod` | A fork at a commit, which has a date | The ones that cover the release `go.mod` requires, and the ones whose fix came out after that day |
| `go.mod` | A folder | The ones that cover the release it stands in for |
| `composer.lock` | A branch, `dev-main` or `6.4.x-dev`, at a commit with a date | The ones whose fix came out after that day, or never reached that line |
| `requirements.txt`, `Pipfile.lock` | A commit, with no date | Every advisory of the package |
| `requirements.txt`, `Pipfile.lock` | A branch, or nothing: the newest commit is installed | The ones with no fix |
| `requirements.txt` | An address with no name, `git+https://github.com/huggingface/peft` | The same as with its name, when PyPI's `peft` says that it comes from there. If not, it is listed with no advisories |

If no advisory names the package, it is not listed: there is nothing to miss. An advisory that names the fork
itself is compared with the fork's version, as an ordinary alert. When pip resolves a requirements file,
`pip-audit` gets the name and the number of each package from it, and nothing is left to list.

It says "may" because dates and numbers cannot tell whether somebody copied a fix into a fork. Read the
advisory, look for its fix in the code you build, and move to a release if you can.

A branch in `composer.lock` can also have alerts, because OSV.dev compares names like `dev-main` in its own
way. Then the package is in two of the counts.

## What other scanners say

Run on 24 December 2026.

- **`govulncheck`.** We wrote a program that calls `CombinedMult` of circl, which has a known bug
  ([GHSA-q9hv-hpm4-hj6x](https://github.com/advisories/GHSA-q9hv-hpm4-hj6x)). With circl 1.3.3, govulncheck
  1.1.4 says "Your code is affected by 2 vulnerabilities". With a fork whose code for it is the same, through
  a `replace` line, it says "No vulnerabilities found". It looks for the fork's name, and no advisory has it;
  the source of 1.11.0, the newest, does the same. This is on purpose: a replaced module may have the fix, and the Go
  team [prefers silence to a false alarm](https://github.com/golang/go/issues/78586). depquiet gives neither:
  it says that it does not know.
- **`osv-scanner`** 2.8.1 says nothing of a fork in `go.mod` either. It does not report `minimist` 1.2.5 when
  `yarn.lock` or `pnpm-lock.yaml` takes it from GitHub; `npm audit` and `pnpm audit` do, from their own lockfiles.

## Before 0.117.0

depquiet left these packages out without a word, and could answer "No vulnerabilities found":

| Lockfile | Packages from | Releases |
|---|---|---|
| `poetry.lock`, and `uv.lock` unless `uv audit` read it | git, a file, a folder; in Poetry also a URL | all, up to 0.116.1 |
| `Pipfile.lock` | git, a URL, a file | all, up to 0.116.1 |
| `pnpm-lock.yaml`, when pnpm is not installed | git, a URL, a file | all, up to 0.116.1 |
| `requirements.txt` written by `pip-compile` or `uv pip compile` | git, a URL | 0.34.0 to 0.116.1 |
| `Gemfile.lock` | git, a folder | 0.75.0 to 0.116.1 |
| `yarn.lock` | git, a URL, a file | 0.116.0 and 0.116.1 |
| `package-lock.json`, when npm is not installed | git, a file | 0.116.0 and 0.116.1 |

A project with rack 2.2.3 from GitHub, which has 39 known vulnerabilities, got none of them.

## In other formats

- `--json`: `packages` has the counts (null when the input does not list the packages, as in a Trivy report)
  and `not_checked` the packages, each with `why`, `advisories` and `severity`. `partial` is true when there
  is one. An alert of a package from elsewhere has `locked_from`, and `from_fork` if it is a fork.
- The GitHub Action: the job summary has both, and the output `not-checked` the number of packages.
- `depquiet advisory`: how many published versions are affected, how many are not, and how many are
  [unknown](advisory.md#what-it-reports).

The idea of an explicit count of what is unknown is [Alex Shev's](https://dev.to/alexshev/comment/413ic).
