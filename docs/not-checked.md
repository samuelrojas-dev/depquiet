# What could not be checked

An advisory names the releases of a package on a registry. A project can also take a package from git, from
a URL, from a branch or from a fork, and then there may be no release to compare. A scanner that says
nothing about those looks the same as one that found nothing.

So depquiet reads the code of those packages and compares it with the fix of each advisory. What the code
does not settle is listed, with the advisories to read, and every scan ends with three counts. This is a
project whose `go.mod` builds `golang.org/x/net` from GitHub, at the commit of release 0.17.0:

```
🔴 ACTION REQUIRED: 21 alerts
   • golang.org/x/net  21 alerts  FIX: update to 0.64.0
     CVE-2023-45288, CVE-2026-33814, CVE-2026-97044, CVE-2026-97047 and 17 more
     from the fork github.com/golang/net v0.0.0-20231010000000-b225e7ca6dde: update it there
     CVE-2023-45288: its code lacks the fix: http2/frame.go is still as in 0.20.0 (depquiet explain
     shows the other 20)
     → main.go

✅ CHECKED IN THE CODE: 1 package, with no release to compare
   • golang.org/x/net
     the fork github.com/golang/net v0.0.0-20231010000000-b225e7ca6dde does not have the bugs of 2
     advisories: GHSA-4374-p667-p6c8, GHSA-qppj-fm5r-hxr3

❔ NOT CHECKED: 1 package, with no release to compare
   • golang.org/x/net
     go.mod builds the fork github.com/golang/net v0.0.0-20231010000000-b225e7ca6dde, a commit of
     2023-10-10, instead. It may lack the fix of 2 more advisories: GO-2026-5942, GO-2026-5026

Total: 21 alerts — 21 actionable
1 locked package: 1 with alerts, 0 without, 1 not checked
```

`osv-scanner` 2.8.1 answers "No issues found" for the same project. OSV.dev has 23 advisories for 0.17.0: they
are the 21 alerts and the 2 that were not checked.

A project with something that was not checked is never called clean. The exit code does not change for it,
because nobody knows yet whether there is a problem. An alert that comes from the code counts like any other.

It is not rare. Of 1,704 popular projects with a lockfile, 434 take at least one package from outside a registry,
and in 16 it may lack the fix of a known vulnerability, going by dates and numbers
([the study](../research/2026-12-not-checked/README.md)).

## The code is compared with the fix

An advisory says which releases have the bug, and most link the commit that fixes it. For each one:

1. **The files that the fix changed.** If the project's copy of them is, byte for byte, the one of an affected
   release, it lacks the fix. If it is the one of a release that is not affected, it does not have the bug. When the
   advisory links no commit, all the files that the first fixed release changed are compared, up to 150.
2. **The lines**, when somebody changed those files. The commit removes some lines and adds others. With 80% of the
   new ones or more, and 10% of the old ones or fewer, the code has the fix. With half of the old ones or more, and 10%
   of the new ones or fewer, it lacks it. White space does not count.

Before depquiet believes those lines, it tests them on other releases of the package. An answer that they get wrong
is not used.

| The code | The report says |
|---|---|
| lacks the fix | An alert like any other, sorted by the same [rules](triage.md) |
| seems to lack it: none of the new lines are there, and nothing else proves it | An alert for REVIEW |
| does not have the bug | No alert. The package is listed under CHECKED IN THE CODE |
| nobody can tell | Listed under NOT CHECKED |

Every answer names its evidence: the commit, the files, and the release they are the same as, or how many lines were
found. `depquiet explain CVE-...` shows it for one alert. When the lockfile also gives a version number, that number
[counts too](#a-package-with-a-version-number-is-compared).

### How often it is right

We asked about 13,723 published releases of 1,112 advisories, in six ecosystems, without telling depquiet their
number. An answer is right when it is what the advisory says of that release:

| The release | Right | Wrong | Nobody can tell |
|---|--:|--:|--:|
| has the bug (6,857) | 56.5% | 0.2% | 43.3% |
| has the fix (5,482) | 52.9% | 0.3% | 46.8% |
| has a copy of the fix, in an older line (832) | 62.9% | 1.4% | 35.7% |
| is from before the bug (552) | 16.7% | 7.2% | 76.1% |

- The worst mistake would be to say that vulnerable code has the fix, because it hides an alert. That is the 0.2%: 12
  of 6,857. In 10 of them the files are the same as in a release that the advisory says does not have the bug, and the
  other 2 do have the fix.
- When the advisory links the commit of the fix, depquiet recognized the copy in an older line, which is the nearest
  thing to a fork, in 494 of 581 (85%).
- Code from before the bug gets a false alarm more often: it has none of the lines of the fix either.

[How it was measured, every total, and what it does not tell](../benchmarks/fork_check/README.md).

### What it does not do

- **It compares text, not behavior.** A team can fix a bug in its own way, in another file. Then the file of the fix
  is still the old one, and the alert says so.
- **Only GitHub**, a folder of the project, and what Go keeps in its module cache. A private repository answers "not
  found" and stays unchecked, unless Go has already downloaded it.
- It reads up to 300 advisories in one scan, the most severe first.
- When GitHub does not answer, or wants no more requests, the report says so, and the rest stays unchecked.
- Without `git` it compares lines only.
- With `--offline` nothing is read.

What it sends, and to whom, is in [SECURITY.md](../SECURITY.md#what-depquiet-sends-over-the-network).

## A package with a version number is compared

Lockfiles give a version number for most packages that come from git, a URL, a file or a folder. depquiet
compares that number, as `npm audit` and `uv audit` do, and says where the package comes from:

```
   • jinja2  4 alerts  FIX: update to 3.1.6
     CVE-2024-34064, CVE-2024-56326, CVE-2025-27516, CVE-2024-56201
     from git, github.com/pallets/jinja at d9de4bb215fd: update it there
     CVE-2024-34064: its code lacks the fix: src/jinja2/filters.py is still as in 3.1.3 (depquiet
     explain shows the other 3)
```

- **A fork can have the fix and keep the old number**, so its code is compared too. If it does not have the bug, the
  alert is filtered, and the report says why. If that settles nothing, and the repository is not the one that the
  registry names for the package, the alert goes to REVIEW.
- **Malware does not count here.** It is in a release on the registry, not in a repository of that name.
- The project's own code is left out: workspace members, `link:`, `-e .`, a folder with no version number in
  `uv.lock`, and in `go.mod` a folder with a module of the same owner or the one that the project is in.

## Which advisories a package without one is asked about

| | What the lockfile gives | Advisories |
|---|---|---|
| `go.mod` | A fork with a tag, `v9.6.1-fork.1` | The advisories that cover 9.6.1 |
| `go.mod` | A fork at a commit, which has a date | The ones that cover the release `go.mod` requires, and the ones whose fix came out after that day |
| `go.mod` | A folder | The ones that cover the release it stands in for |
| `composer.lock` | A branch, `dev-main` or `6.4.x-dev`, at a commit with a date | The ones whose fix came out after that day, or never reached that line |
| `requirements.txt`, `Pipfile.lock` | A commit, with no date | Every advisory of the package |
| `requirements.txt`, `Pipfile.lock` | A branch, or nothing: the newest commit is installed | The ones with no fix |
| `requirements.txt` | An address with no name, `git+https://github.com/huggingface/peft` | The same as with its name, when PyPI's `peft` says that it comes from there. If not, it is listed as not checked, with no advisories |

If no advisory names the package, it is not listed: there is nothing to miss. An advisory that names the fork
itself is compared with the fork's version, as an ordinary alert. When pip resolves a requirements file,
`pip-audit` gets the name and the number of each package from it, and nothing is left to list.

The ones that the code does not settle are listed as not checked. It says "may" because dates and numbers cannot tell
whether somebody copied a fix. Read the advisory, look for its fix in the code you build, and move to a release if you
can.

A branch in `composer.lock` can also have alerts, because OSV.dev compares names like `dev-main` in its own
way. Then the package is in two of the counts.

## What other scanners say

Run on 24 December 2026.

- **`govulncheck`.** We wrote a program that calls `CombinedMult` of circl, which has a known bug
  ([GHSA-q9hv-hpm4-hj6x](https://github.com/advisories/GHSA-q9hv-hpm4-hj6x)). With circl 1.3.3, govulncheck
  1.1.4 says "Your code is affected by 2 vulnerabilities". With a fork whose code for it is the same, through
  a `replace` line, it says "No vulnerabilities found". It looks for the fork's name, and no advisory has it;
  the source of 1.11.0, the newest, does the same. This is on purpose: a replaced module may have the fix, and the Go
  team [prefers silence to a false alarm](https://github.com/golang/go/issues/78586). depquiet reads the code
  instead, and says when it does not know.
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
  is one. `checked_in_code` has the packages whose code does not have some bugs, with the evidence for each advisory.
- An alert of a package from elsewhere has `locked_from`, and `from_fork` if it is a fork. `fix_reading` is what its
  code says: `verdict` (`has`, `lacks` or `seems to lack`), `fix`, `files`, `same_as` (a release), or
  `removed_lines_found` and `added_lines_found`, each as found and total. `by_code` is true when there was no number to
  compare, and the code is the only reason for the alert.
- The GitHub Action: the job summary has them, and the output `not-checked` the number of packages.
- `depquiet advisory`: how many published versions are affected, how many are not, and how many are
  [unknown](advisory.md#what-it-reports).

The idea of an explicit count of what is unknown is [Alex Shev's](https://dev.to/alexshev/comment/413ic).
