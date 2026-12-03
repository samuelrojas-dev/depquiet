# Range check

`depquiet --range-check` looks for vulnerable code that every scanner calls clean: releases that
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
🔍 Range check: 1 installed release(s) that an advisory's range leaves out still have the code its fix removes (scanners report them clean):
   🔴 transformers 5.12.0: GHSA-x9r9-c232-4q39 (affected from 4.49.0 to 5.8.1, no patched release named) leaves it out, but transformers/generation/utils.py still has 6 of the 6 lines its fix removes and 1 of the 10 it adds (https://github.com/huggingface/transformers/commit/cbc1651a032b923da7f4b44b3d0e6f68e6ba6b55).
```

## How it works

For each distribution installed in the project's environment (its `.venv`; for a uv project
without one, a temporary environment synced from `uv.lock`, as `--fix-evidence` does):

1. Every advisory of the package, from OSV.dev.
2. The advisories whose range does not cover the installed release, and that have a range
   with no patched release ending below it.
3. Each fix commit the advisory links on GitHub: its diff, from GitHub (a `git fetch` of the
   commit when that fails), cached for good.
4. The installed file of each file the commit changes, by its path in the package's `RECORD`.
   Tests, docs and build files are skipped. Lines shorter than 12 characters are not counted,
   and a line both removed and added (moved) is dropped from both sides.

A release is reported when its files have at least 80% of the lines the fix removes (and at
least 3 of them) and at most 20% of the lines it adds.

It stays quiet when:

- the installed files have the lines a fix commit adds: the release has the fix, as a release
  that got it by a backport does;
- the fix only adds lines, like the commit linked to litellm's CVE-2024-6825: nothing then
  shows that the code it guards against is still there;
- the changed files are not installed, or the code moved: nothing to compare.

## Limits

- Only advisories that link a fix commit on GitHub, and only ranges without a patched release.
- A commit linked as the fix can be a test or a hardening next to the real fix. Requiring the
  removed lines, not only the added ones, is what keeps such commits from producing a report.
- Compiled code is not read: a fix in C or Rust says nothing here.
- It reports, never filters, and does not change the exit code.
- It needs network access (OSV.dev, GitHub) and is skipped with `--offline`.
