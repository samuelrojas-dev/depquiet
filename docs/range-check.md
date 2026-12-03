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

## Across GitHub

[The range study](https://github.com/samuelrojas-dev/depquiet/blob/main/benchmarks/range_check/README.md)
ran the same check on every PyPI advisory with a fix commit, then counted public repositories
that lock one of the releases it found: at least 6,049, among them 2,138 on a transformers
release that GHSA-x9r9-c232-4q39 leaves out. pydantic-ai moved its lock to 5.17.0
([#16123](https://github.com/pydantic/pydantic-ai/pull/16123)).

## Eight popular projects

The `range-check benchmark` workflow runs `--range-check` on the uv projects of the fix
evidence benchmark, at pinned commits (December 3, 2026):

| Project | Reported |
|:--|:--|
| paperless-ngx | transformers 5.13.1, GHSA-x9r9-c232-4q39 |
| posthog | nltk 3.9.4, GHSA-9r6g-266r-89x4 |
| mlflow, mitmproxy, saleor, langflow | nothing |
| zulip, mealie | not run: `uv sync` failed (python-ldap needs a system library) |

Both reports were checked by hand against the wheels on PyPI.

## How it works

For each distribution installed in the project's environment (its `.venv`; for a uv project
without one, a temporary environment synced from `uv.lock`, as `--fix-evidence` does):

1. Every advisory of the package, from OSV.dev.
2. The advisories whose range does not cover the installed release, and either have a range
   with no patched release ending below it, or name a patched release at or below it while
   the installed release came out before the advisory was published (from PyPI's upload
   dates).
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

- Only advisories that link a fix commit on GitHub.
- A commit linked as the fix can be a test or a hardening next to the real fix. Requiring the
  removed lines, not only the added ones, is what keeps such commits from producing a report.
- Compiled code is not read: a fix in C or Rust says nothing here.
- It reports, never filters, and does not change the exit code.
- It needs network access (OSV.dev, GitHub) and is skipped with `--offline`.
