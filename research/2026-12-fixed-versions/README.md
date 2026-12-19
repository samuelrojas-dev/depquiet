# Fixed versions that do not contain the fix

A GitHub advisory tells scanners which release first fixes a vulnerability. If that release does
not actually contain the fix, every scanner reading the advisory reports the vulnerable release as
safe. Dependabot will even open a pull request that upgrades to it.

This study checks that claim against the code. For every GitHub-reviewed advisory published from
1 January 2025 to 17 December 2026 that cites a fix commit, it reads the commit, reads the release
the advisory calls fixed, and asks whether the fix is in it.

**Result: 12,943 advisory entries checked in eight ecosystems, 153 candidates, 12 new errors
confirmed by hand and sent to GitHub as corrections.** The same scripts also found again the 8
errors of this kind that had been corrected by hand before they were written. As of
18 December 2026, none of the 20 corrections has been merged.

## How it was checked

Three scripts, all in [`corrections/`](../../corrections/):

- [`fixed_in_release.py`](../../corrections/fixed_in_release.py) reads the **published package**
  of the fixed version on PyPI, npm, crates.io, RubyGems and the Go module proxy (wheel, tarball,
  crate, gem or module zip). It reports a fixed release that came out at least two days before
  the fix was written (`after_release`), or that lacks the lines the fix adds while a later
  release has them (`missing_in_fixed`).
- [`fixed_in_tag.py`](../../corrections/fixed_in_tag.py) does the same for Maven, Packagist and
  NuGet using the **release tag** in the fix commit's repository. A tag is not the published
  package, so this check is weaker. Maven Central rate-limits this tool, and Packagist and NuGet
  were not reachable from where the scripts ran.
- `fixed_in_release.py --many` covers advisories that cite 2 to 6 commits, often one per release
  line. A release is reported only when **every** commit says it lacks the fix.

Every candidate was then checked by hand against the published files. Rules were added for each
kind of false alarm the hand checks found, and every candidate is kept, with its outcome, in
[`fixed_in_release_checked.json`](../../corrections/fixed_in_release_checked.json) and
[`fixed_in_tag_checked.json`](../../corrections/fixed_in_tag_checked.json). The rules cover:

- a rebased commit (the author date is used, not the commit date)
- a commit that belongs to another fixed range of the same advisory
- a commit that changes no source file
- a merge of the main branch into a feature branch

| Check | Ecosystems | Entries | Candidates |
|---|---|--:|--:|
| Published package, one fix commit | PyPI, npm | 4,523 | 72 |
| Published package, one fix commit | Go, crates.io, RubyGems | 2,401 | 10 |
| Release tag, one fix commit | Maven, Packagist, NuGet | 3,764 | 64 |
| Published package, 2 to 6 fix commits | PyPI, npm, crates.io, RubyGems | 2,255 | 7 |
| **Total** | | **12,943** | **153** |

Notes on the counts:

- The PyPI and npm candidates include some flagged before the later rules existed.
- The tag check found no single tag for 1,160 entries: 953 NuGet, 159 Maven and 48 Packagist. So
  its NuGet coverage is low.
- The 2-to-6-commit check for Go was not finished.

## The 12 new errors

| Advisory | Package | Severity | Said fixed in | Fix first in | Correction |
|---|---|---|---|---|---|
| [GHSA-rj4j-2jph-gg43](https://github.com/advisories/GHSA-rj4j-2jph-gg43) | Go `github.com/lf-edge/ekuiper/v2` | Critical | 2.3.0 | 2.3.1 | [#12877](https://github.com/github/advisory-database/pull/12877) |
| [GHSA-r44w-v6gf-x3p6](https://github.com/advisories/GHSA-r44w-v6gf-x3p6) | PyPI `pyload-ng` | High | 0.5.0b3.dev101 | 0.5.0b3.dev102 | [#12870](https://github.com/github/advisory-database/pull/12870) |
| [GHSA-cjjf-27cc-pvmv](https://github.com/advisories/GHSA-cjjf-27cc-pvmv) | PyPI `pyload-ng` | High | 0.5.0b3.dev91 | 0.5.0b3.dev94 | [#12875](https://github.com/github/advisory-database/pull/12875) |
| [GHSA-hfpq-x728-986j](https://github.com/advisories/GHSA-hfpq-x728-986j) | crates.io `netavark` | High | (wrong package) | `aardvark-dns` 1.17.1 | [#12880](https://github.com/github/advisory-database/pull/12880) |
| [GHSA-p28p-j94q-pg32](https://github.com/advisories/GHSA-p28p-j94q-pg32) | Maven `org.http4k:http4k-security-digest` | High | 5.42.0.0 | no public 5.x | [#12881](https://github.com/github/advisory-database/pull/12881) |
| [GHSA-mw8m-398g-h89w](https://github.com/advisories/GHSA-mw8m-398g-h89w) | PyPI `changedetection.io` | Moderate | 0.53.7 | 0.54.1 | [#12871](https://github.com/github/advisory-database/pull/12871) |
| [GHSA-46r5-x6jq-v8g6](https://github.com/advisories/GHSA-46r5-x6jq-v8g6) | PyPI `mlflow` | Moderate | 3.11.0rc0 | 3.11.0rc1 | [#12872](https://github.com/github/advisory-database/pull/12872) |
| [GHSA-9w53-xr52-mwgj](https://github.com/advisories/GHSA-9w53-xr52-mwgj) | PyPI `sglang` | Moderate | 0.5.4 | 0.5.4.post1 | [#12874](https://github.com/github/advisory-database/pull/12874) |
| [GHSA-gmx5-frv9-9m9f](https://github.com/advisories/GHSA-gmx5-frv9-9m9f) | Go `github.com/mattermost/mattermost-plugin-calls` | Moderate | 1.10.0 | 1.11.0 | [#12878](https://github.com/github/advisory-database/pull/12878) |
| [GHSA-j65m-hv65-r264](https://github.com/advisories/GHSA-j65m-hv65-r264) | Go `github.com/pinchtab/pinchtab` | Moderate | 0.8.5 | 0.8.6 | [#12879](https://github.com/github/advisory-database/pull/12879) |
| [GHSA-q3m2-crgq-5p3q](https://github.com/advisories/GHSA-q3m2-crgq-5p3q) | PyPI `ironic` | Low | 24.1.3, 26.1.1, 29.0.1 | 24.1.4, 26.1.2, 29.0.2 | [#12873](https://github.com/github/advisory-database/pull/12873) |
| [GHSA-j2pc-v64r-mv4f](https://github.com/advisories/GHSA-j2pc-v64r-mv4f) | Maven `io.github.ascopes:protobuf-maven-plugin` | Low | 3.10.2 | 3.10.3 | [#12882](https://github.com/github/advisory-database/pull/12882) |

The 8 found again were corrected by hand earlier:

- Signal K Server [GHSA-93jc-vqqc-vvvh](https://github.com/advisories/GHSA-93jc-vqqc-vvvh)
- three ExecuTorch advisories ([GHSA-84m3-f99p-cqx5](https://github.com/advisories/GHSA-84m3-f99p-cqx5), [GHSA-hj95-mhgf-jxc4](https://github.com/advisories/GHSA-hj95-mhgf-jxc4), [GHSA-xc7w-r669-48pf](https://github.com/advisories/GHSA-xc7w-r669-48pf))
- MLflow [GHSA-65h7-c7c4-mghx](https://github.com/advisories/GHSA-65h7-c7c4-mghx)
- Streamlit [GHSA-vqwp-45wm-r9r5](https://github.com/advisories/GHSA-vqwp-45wm-r9r5)
- scim-patch [GHSA-9m6g-wc8r-q59c](https://github.com/advisories/GHSA-9m6g-wc8r-q59c)
- NestJS [GHSA-wf42-42fg-fg84](https://github.com/advisories/GHSA-wf42-42fg-fg84), corrected by someone else

## How these errors happen

Six patterns, each seen at least once:

- **The release was cut before the fix.** This is the most common: the fixed version is the
  release that was current when the report came in, not the first one after the fix.
  changedetection.io 0.53.7 came out about 13 hours before its fix commit. SGLang 0.5.4 came out
  about an hour before.
- **The fix existed only on a branch the release was not cut from.** The eKuiper 2.3.0 source has
  none of the fix (commit of 6 November 2025). 2.3.1 has all of it.
- **A tag moved after the Go proxy stored it.** PinchTab's GitHub tag v0.8.5 points to a commit
  with the fix. But the Go module proxy recorded v0.8.5 two days earlier, at a commit without it,
  and Go never changes a stored version. So `go get` installs the version without the fix.
- **The upstream bulletin itself is wrong.** OpenStack's OSSA-2025-001 lists Ironic 24.1.3,
  26.1.1 and 29.0.1 as fixed. All three were released before the fix was merged, some seven
  months before. The GitHub advisory copies the bulletin.
- **The fix exists only in a paid edition.** The http4k advisory calls 5.42.0.0 fixed, meaning an
  Enterprise build. The public 5.42.0.0 on Maven Central is from 2024, and no public 5.x release
  has the fix.
- **The advisory names the wrong package.** GHSA-hfpq-x728-986j names the `netavark` crate. The
  bug and its fix are in `aardvark-dns`, a separate crate from a separate repository.

## The copies

> **Correction (18 December 2026).** The first version of this section said a correction at
> GitHub does not reach pip-audit, because pip-audit reads the PYSEC records through the PyPI
> JSON API. That was wrong. The PyPI JSON API also reports GitHub's ranges. On 18 December 2026
> it listed the advisory for eight releases that only the GitHub advisory covers and the PYSEC
> record does not: `gradio` 4.8.0, `virtualenv` 20.29.0, `vllm` 0.29.0, `mlflow` 3.10.0,
> `transformers` 5.4.0, `keras` 3.10.0, `langchain` 0.0.300 and `django` 4.1.13. So once GitHub
> merges a correction, pip-audit should see it too.

Of the open PyPI corrections sent to GitHub, 27 have a PYSEC copy with exactly the old, wrong
range. That only matters for tools that read the PYSEC records alone.

On 18 December 2026 the PyPI JSON API did not list the advisory for any of these releases:
`sglang` 0.5.4, `pyload-ng` 0.5.0b3.dev91, `mlflow` 3.11.0rc0 and 3.9.0, `ironic` 29.0.1,
`executorch` 0.7.0 and `streamlit` 1.53.1. All of them lack the fix. The PyPI JSON API misses
them because both GitHub and PYSEC have the same wrong range.

A pull request correcting 31 PYSEC records was opened ([pypa/advisory-database#447](https://github.com/pypa/advisory-database/pull/447)).
A maintainer asked to wait until each GitHub correction is merged, so it will be resent in parts
as they are. The Go vulnerability database (`govulncheck`) has the same wrong fixed versions as
GitHub for the eKuiper, Mattermost Calls and PinchTab advisories (GO-2025-4158, GO-2025-4254 and
GO-2026-4821). `govulncheck` reads that database, not GitHub's, so suggested edits were sent there
too on 19 December 2026 ([golang/vulndb#7158](https://github.com/golang/vulndb/issues/7158),
[#7159](https://github.com/golang/vulndb/issues/7159), [#7160](https://github.com/golang/vulndb/issues/7160)).

## Limits

- Only advisories that cite their fix commit can be checked: 12,943 entries out of all those
  published in the period.
- A fix that is too small to match by its lines (fewer than 3 added source lines) is judged by
  dates only. A backport rewritten for its branch can look missing, which is why every candidate
  was checked by hand.
- The Maven, Packagist and NuGet check reads git tags, not the published packages. For the two
  Maven errors, the published sources jars were checked by hand.
- 20 corrections are counted here and none is merged yet. The count is what this study claims,
  not what GitHub has accepted. [`corrections/README.md`](../../corrections/README.md) records each
  one's status as it changes.

## Reproduce

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/github/advisory-database adb
git -C adb sparse-checkout set advisories/github-reviewed
python corrections/fixed_in_release.py adb --since 2025-01-01
python corrections/fixed_in_release.py adb --since 2025-01-01 --many
python corrections/fixed_in_tag.py adb --since 2025-01-01
```

The weekly *fixed in release* workflow runs the first and third over the last 30 days.

A follow-up, [*Vulnerable ranges that start too late*](../2026-12-late-ranges/README.md), checks
the other end of the range.
