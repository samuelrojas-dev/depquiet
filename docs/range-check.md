# Range check

`depquiet --range-check` looks for vulnerable code that scanners call clean: releases that
an advisory's range leaves out, whose installed files still have the code the advisory's fix
removes.

## The gap

An advisory with no patched release ends its range at the newest release its authors knew of
(`last_affected`). Releases published later, before the fix ships, fall outside the range.
pip-audit, Dependabot and every tool that reads OSV or GitHub's advisory data then report them
clean, and they stay clean in the data until someone edits the advisory.

Real case, checked December 3, 2026:
[GHSA-x9r9-c232-4q39](https://github.com/advisories/GHSA-x9r9-c232-4q39) says transformers
from 4.49.0 to 5.8.1 downloads a model's custom generation code before the user agrees to run
it, and names no patched release. It was published on September 1, 2026, when 5.16.1 was
already out. The fix,
[commit cbc1651](https://github.com/huggingface/transformers/commit/cbc1651a032b923da7f4b44b3d0e6f68e6ba6b55),
shipped in 5.17.0 on September 9. The fifteen releases from 5.9.0 to 5.16.1 still have every
line that commit removes from `generation/utils.py`, and one of the ten it adds. A project on
transformers 5.12.0 gets no alert from any of those tools.

```text
🔍 Range check: 1 installed or locked release(s) that an advisory's range leaves out still have the code its fix removes (scanners report them clean):
   🔴 transformers 5.12.0: GHSA-x9r9-c232-4q39 (affected from 4.49.0 to 5.8.1, no patched release named) leaves it out, but transformers/generation/utils.py still has 6 of the 6 lines its fix removes and 1 of the 10 it adds (https://github.com/huggingface/transformers/commit/cbc1651a032b923da7f4b44b3d0e6f68e6ba6b55).
```

## The same gap with a patched release named

An advisory that names a patched release can still miss vulnerable releases:

- the release it names lacks the fix. [GHSA-v9w6-9hq9-33ch](https://github.com/advisories/GHSA-v9w6-9hq9-33ch)
  says LightRAG's path traversal is fixed in 1.3.8. The 1.3.8 and 1.3.9 wheels on PyPI still
  join the uploaded file name to the input folder unchecked; the fix,
  [commit 60777d5](https://github.com/HKUDS/LightRAG/commit/60777d535b719631680bcf5d0969bdef79ca4eaf),
  shipped in 1.4.0;
- a branch is not listed. [GHSA-vrcr-9hj9-jcg6](https://github.com/advisories/GHSA-vrcr-9hj9-jcg6)
  lists Django 4.2, 5.1 and 5.2. Django 5.0.14, out of support when it was published, still has
  the code the fix removes from `django/core/serializers/xml_serializer.py`.

For these, a release is checked only when the advisory names a patched release at or below it
and the release came out on PyPI before the advisory was published. A release that came out
after the fix was known is left alone.

A third case, found by the benchmark below:
[GHSA-9r6g-266r-89x4](https://github.com/advisories/GHSA-9r6g-266r-89x4) says nltk's Stanford
wrappers stop running unverified JAR files in 3.9.4. Its fix commits, which add
`_verify_jar_sandbox` to `nltk/internals.py`, first shipped in 3.10.3 (the advisory links that
release). The 3.9.4 to 3.10.2 wheels on PyPI do not have it.

## Rust, Go, PHP, Ruby and npm

`--range-check` also reads `Cargo.lock`, `go.mod`, `composer.lock`, `Gemfile.lock` and
`package-lock.json` (lockfile v2 or v3). Nothing is
installed there, so it reads the code of each pinned release where it is published:

- Rust: the `.crate` from crates.io, placed at its folder in the repository by its
  `.cargo_vcs_info.json`, so one crate's `src/lib.rs` is not read as another's;
- Go: the file at the module version's tag on GitHub;
- PHP: the file at the commit Packagist records for the release;
- Ruby: the file at the release's tag on GitHub (`v1.2.3`, else `1.2.3`), which a gem is
  built from;
- npm: the tarball from the registry, placed at the package's folder in the repository
  (`repository.directory`, as in a monorepo), when the package's `repository` is the fix
  commit's repository.

npm has a gap the others do not: many packages publish built code (TypeScript compiled to
JavaScript, bundles), not the files the fix commit changes, so there is nothing to compare
and nothing is said. Of the 158 npm advisories from 2025 and 2026 that end at a
`last_affected` release and link a fix commit, the tarball of the newest release had the
changed files for 29; 91 publish built code (@angular/*, most of openclaw), and the rest
link a fix in another repository or one that could not be fetched (December 6, 2026). None
of the 29 left out a release that still had the code.

It is stricter than the Python check, because the study of these ecosystems showed more ways
for a linked commit to mislead: a fix commit in another repository than the package's is
skipped, so is a merge commit (its diff is the whole merged branch: that is how Symfony's YAML
advisory looked wrong when it was not), and a report needs the newest release to have the
fix. Release days come from crates.io, proxy.golang.org, Packagist, rubygems.org and the npm
registry.

Each finding also names the release to move to: the lowest regular release above the locked
one whose files have the fix, found by bisecting the releases up to the newest (which the
control already read). A pre-release is never named, so a fix first shipped in `4.21.0.rc1`
is suggested as a stable release that has it. A release whose files cannot be read counts as
lacking the fix, so the answer can only err toward a newer release. It ends the terminal line
("41.0.4 has the fix."), is `upgrade_to` in `--json` and SARIF, and has a column in the Job
Summary. The search assumes a fix stays once it is in, which a later regression would break.

```text
🔍 Range check: 2 installed or locked release(s) that an advisory's range leaves out still have the code its fix removes (scanners report them clean):
   🔴 github.com/kyverno/kyverno 1.17.1: GHSA-f9g8-6ppc-pqq4 (the advisory names 1.17.0 as patched; 1.17.1 came out on 2026-02-19, before the advisory was published on 2026-04-16) leaves it out, but pkg/engine/apicall/executor.go still has 3 of the 3 lines its fix removes and 0 of the 6 it adds (https://github.com/kyverno/kyverno/commit/c2eab00033e635bda4e4efb58c1b472b41728bb6).
   🔴 wasmtime 41.0.3: GHSA-243v-98vx-264h (the advisory names 24.0.6, 36.0.6, 40.0.4 as patched; 41.0.3 came out on 2026-02-04, before the advisory was published on 2026-02-24) leaves it out, but crates/wasmtime/src/runtime/component/func/options.rs, crates/wasmtime/src/runtime/component/func/typed.rs and 3 more still has 7 of the 8 lines its fix removes and 3 of the 110 it adds (https://github.com/bytecodealliance/wasmtime/commit/301dc7162cca51def19131019af1187f45901c0a).
```

Both cases above were run for real: the Rust one on a `Cargo.lock` against crates.io, the Go
one on Windows against OSV.dev, proxy.golang.org and GitHub (December 4, 2026). GitHub merged
the wasmtime correction on December 7, so 41.0.3 is no longer reported. [The study](https://github.com/samuelrojas-dev/depquiet/blob/main/benchmarks/range_check/README.md#beyond-pypi-rust-go-php-and-ruby)
lists the advisories found this way and the ones rejected by hand.

## Across GitHub

[The range study](https://github.com/samuelrojas-dev/depquiet/blob/main/benchmarks/range_check/README.md)
ran the same check on every PyPI advisory with a fix commit, then counted public repositories
that lock one of the releases it found: at least 6,049, among them 2,138 on a transformers
release that GHSA-x9r9-c232-4q39 leaves out. pydantic-ai moved its lock to 5.17.0
([#16123](https://github.com/pydantic/pydantic-ai/pull/16123)).

## Eight popular projects

The `range-check benchmark` workflow runs `--range-check` on the uv projects of the fix
evidence benchmark, at pinned commits. Since 0.79.0 they are read from their lockfiles and
PyPI's wheels, without installing anything (run of December 5, 2026):

| Project | Reported |
|:--|:--|
| paperless-ngx | transformers 5.13.1, GHSA-x9r9-c232-4q39 (5.17.0 has the fix) |
| posthog | nltk 3.9.4, GHSA-9r6g-266r-89x4 (3.10.3 has the fix) |
| mlflow, mitmproxy, saleor, langflow, zulip, mealie | nothing |

In the run of December 6, 2026 (0.80.0), torch (langflow, posthog, paperless-ngx, including
the `+cpu` builds) and tensorflow (mlflow) were read by range requests, with nothing new
reported. Only uwsgi (zulip, sdist only) was not read, and is named in a warning.

Both reports were checked by hand against the wheels on PyPI. zulip and mealie were not read
before 0.79.0: `uv sync` failed on python-ldap, which needs a system library.

When another record of the same vulnerability covers the release, what depquiet does depends
on which record leaves it out:

- GitHub's record leaves it out: reported, naming the record that covers it, because
  Dependabot reads only GitHub's records. Until December 7, 2026, RUSTSEC-2026-0021 covered
  wasmtime 41.0.3, so cargo-audit reported it, while GHSA-243v-98vx-264h did not; GitHub has
  since merged the correction.
- Another record leaves it out: not reported, because GitHub's record covers it and PyPI,
  OSV and Dependabot all read that one. The first run on zulip reported twisted 26.4.0 under
  PYSEC-2026-4304, which ends at 25.5.0. 26.4.0 does still have the unescaped
  `wildcardToRegexp()` that the fix replaces (26.10.0 has the fix), but GHSA-8pqf-f4m5-798g
  covers 26.4.0, and PyPI lists it for that release.

A local build that is not on PyPI (torch `2.10.0+cpu`, from PyTorch's own index) is read
from the wheel of its release (`2.10.0`), built from the same tag.

## How it works

For each distribution installed in the project's `.venv` or, without one, for each release
its lockfile pins (`uv.lock`, `poetry.lock`, `Pipfile.lock`, or `==` pins in
`requirements.txt`), read from that release's wheel on PyPI. Nothing is installed or run, so a
project whose dependencies need system libraries to build is read all the same. A wheel is
downloaded only for a release an advisory leaves out (step 2), and only its text files are
unpacked. A wheel over 60 MB (torch, tensorflow) is not downloaded: its zip index and the
files the fix changes are read with HTTP range requests (about 1.5 MB of torch 2.10.0's 75 MB
wheel). A release without a readable wheel (sdist only) is named in a warning,
never called clean. Without a `.venv` or a lockfile with pins, the Python part is skipped
with a warning.

1. Every advisory of the package, from OSV.dev.
2. The advisories whose range does not cover the installed release, and either have a range
   with no patched release ending below it, or name a patched release at or below it while
   the installed release came out before the advisory was published (from PyPI's upload
   dates).
3. Each fix commit the advisory links on GitHub: its diff, from GitHub (a `git fetch` of the
   commit when that fails), cached for good.
4. The installed (or wheel) file of each file the commit changes, by its path in the package's `RECORD`.
   Tests, docs and build files are skipped. Lines shorter than 12 characters are not counted,
   and a line both removed and added (moved) is dropped from both sides.

A release is reported when its files have at least 80% of the lines the fix removes (and at
least 3 of them) and at most 20% of the lines it adds.

Each Python finding also names the release to move to: the lowest regular release above the
installed one whose wheel on PyPI has the fix, found by bisecting the releases up to the newest
(pure-Python wheel first; only text files are read). Nothing is named when the newest wheel
lacks the fix or cannot be read, and a pre-release never is. For transformers 5.12.0 and
GHSA-x9r9-c232-4q39, it names 5.17.0.

It stays quiet when:

- the installed files have the lines a fix commit adds: the release has the fix, as a release
  that got it by a backport does;
- the fix only adds lines, like the commit linked to litellm's CVE-2024-6825: nothing then
  shows that the code it guards against is still there;
- the changed files are not installed, or the code moved: nothing to compare.

## Limits

- Only advisories that link a fix commit on GitHub (and, for Go and PHP, packages whose code is on GitHub).
- A commit linked as the fix can be a test or a hardening next to the real fix. Requiring the
  removed lines, not only the added ones, is what keeps such commits from producing a report.
- Compiled code is not read: a fix in C or Rust says nothing here.
- It reports, never filters, and does not change the exit code.
- In the GitHub Action (`range-check: true`), the findings get a table in the Job Summary and,
  with `sarif`, become code scanning alerts on the lockfile they were read from.
- With `--json`, each result keeps the advisory's `advisory_published` and `advisory_modified`
  as read. A later correction of the range shows up as a newer `modified`, so a result can be
  checked again against the advisory as it is then.
- It needs network access (OSV.dev, GitHub) and is skipped with `--offline`.
