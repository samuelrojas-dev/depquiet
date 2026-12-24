# How many projects lock a package that is not a release?

An advisory names the releases of a package on a registry. This study counts how many popular projects lock
something else: a package from git, a URL, a file, a folder, a branch or a fork. It was run on 24 December 2026,
with depquiet 0.117.0.

**Results**

- Of 1,704 popular projects with a lockfile, **434 (25%)** take at least one package from outside a registry:
  320 from git, 53 build a Go module from a fork, 58 use a folder and 11 a file.
- **32** have a known vulnerability in one of those, going by the version number that the lockfile gives. depquiet
  up to 0.116.1 left some of these packages out without a word
  ([which ones](../../docs/not-checked.md#before-01170)).
- **119** have one with no release to compare: a fork, a branch or a commit.
- In **16** of those, that package **may lack the fix of a known vulnerability**. The worst advisory is critical in
  3 projects and high in 6. In 12 it is a fork in `go.mod`, and `govulncheck` and `osv-scanner`
  [say nothing about those](../../docs/not-checked.md#what-other-scanners-say).

| | With a lockfile | Take one from elsewhere | Known vulnerability in one | No release to compare | May lack a fix |
|---|---|---|---|---|---|
| Python | 316 | 62 | 5 | 17 | 2 |
| TypeScript | 353 | 73 | 6 | 5 | 0 |
| JavaScript | 165 | 13 | 2 | 0 | 0 |
| Rust | 284 | 132 | 16 | 6 | 1 |
| Go | 296 | 66 | 1 | 57 | 11 |
| PHP | 157 | 36 | 0 | 33 | 2 |
| Ruby | 133 | 52 | 2 | 1 | 0 |
| **All** | **1,704** | **434** | **32** | **119** | **16** |

A row is the project's main language, and the lockfiles are all of its lockfiles: the Rust project that may lack a
fix has it in a `go.mod`.

## How it was done

[`measure.py`](measure.py) reads the lockfiles on the default branch of 2,200 projects: the 1,000 most-starred
TypeScript, JavaScript and Python projects on GitHub (20,559 stars or more) and the 300 most-starred of each of
Rust, Go, PHP and Ruby. 496 have none that depquiet reads. It installs and runs nothing. The rules that decide
what is compared and what is listed are [the ones of every scan](../../docs/not-checked.md).

`--count` prints these totals from the file of rows. That file names projects and what they may be exposed to, so
it is not published.

## What it does not tell

- **Whether they are vulnerable.** "May lack a fix" compares days and version numbers. Nobody has read the code of
  those forks yet, and a team can have copied the fix.
- **Test data is left out**, by the name of its folder, and so are `vendor` and `node_modules`. In 14 projects with
  60 folders of lockfiles or more, only the 60 nearest to the root were read.
- **Folders** are often the project's own code under a name of its own, which no advisory has.
- **Private packages count too**: a company's own library from its own repository is "from elsewhere", and no
  advisory names it.
