# Vulnerable releases that advisories leave out

Every Python scanner (pip-audit, Dependabot, anything reading OSV.dev or GitHub's advisory
database) decides "affected or not" from an advisory's version range. This study checks those
ranges against the code: the fix commit each advisory links, and the code of each release.
It is what `depquiet --range-check` does for one environment, run on every advisory. All
numbers are from December 3, 2026.

## Result

**At least 6,049 public repositories on GitHub lock a release that still has the vulnerable
code, and that every scanner reports clean.** Each was counted only after its file was fetched
and read (`reach.py`).

| Package | Advisory | What is wrong with the range | Releases left out | Repositories |
|:--|:--|:--|:--|--:|
| transformers | [GHSA-x9r9-c232-4q39](https://github.com/advisories/GHSA-x9r9-c232-4q39) (high) | ends at 5.8.1, no patched release named; the fix shipped in 5.17.0 | 5.9.0 to 5.16.1 | 2,138 |
| Django | [GHSA-vrcr-9hj9-jcg6](https://github.com/advisories/GHSA-vrcr-9hj9-jcg6) (moderate) | lists 4.2, 5.1 and 5.2; 5.0 was out of support | 5.0 to 5.0.14 | 1,919 |
| streamlit | [GHSA-vqwp-45wm-r9r5](https://github.com/advisories/GHSA-vqwp-45wm-r9r5) (low) | says fixed in 1.53.1; one of its two fixes (the palette one) shipped in 1.59.0 | 1.53.1 to 1.58.0 | 1,398 |
| nltk | [GHSA-9r6g-266r-89x4](https://github.com/advisories/GHSA-9r6g-266r-89x4) | says fixed in 3.9.4; the fix shipped in 3.10.3 | 3.9.4 to 3.10.2 | 610 |
| lightrag-hku | [GHSA-v9w6-9hq9-33ch](https://github.com/advisories/GHSA-v9w6-9hq9-33ch) (moderate) | says fixed in 1.3.8; the fix shipped in 1.4.0 | 1.3.8, 1.3.9 | 7 |

One repository can count under more than one package. The count is a floor: GitHub's code
search returned more than 100 files for 75 of the 120 queries, and only the first 100 of each
were read. GitHub's own (unread) totals are far higher, around 21,700 files for transformers
alone; they are in `reach_results.json` and are not used above.

Whether a project is exposed depends on how it uses the package: the transformers bug needs
text generation with a model from a Hub repository the project does not control, and the nltk
one needs its Stanford wrappers. The point is that no scanner lets anyone ask.

The first project to act on it: [pydantic-ai #16123](https://github.com/pydantic/pydantic-ai/pull/16123)
moved its lock from transformers 5.13.1 to 5.17.0 after [#16108](https://github.com/pydantic/pydantic-ai/issues/16108).

## Corrections proposed

Each of the five advisories above now has a proposed correction in
[github/advisory-database](https://github.com/github/advisory-database), all open as of
December 3, 2026. Until GitHub accepts them, the ranges, and every scanner, stay as they are.

| Advisory | Proposed change | Pull request |
|:--|:--|:--|
| transformers GHSA-x9r9-c232-4q39 | patched in 5.17.0 (was: last affected 5.8.1) | [#12228](https://github.com/github/advisory-database/pull/12228) |
| Django GHSA-vrcr-9hj9-jcg6 | add 5.0a1 to 5.0.14, no patched release | [#12230](https://github.com/github/advisory-database/pull/12230) |
| streamlit GHSA-vqwp-45wm-r9r5 | patched in 1.59.0 (was: 1.53.1) | [#12229](https://github.com/github/advisory-database/pull/12229) |
| nltk GHSA-9r6g-266r-89x4 | patched in 3.10.3 (was: 3.9.4) | [#10796](https://github.com/github/advisory-database/pull/10796), opened by someone else in October |
| lightrag-hku GHSA-v9w6-9hq9-33ch | patched in 1.4.0 (was: 1.3.8) | [#12225](https://github.com/github/advisory-database/pull/12225) |

An earlier correction for transformers (#10502) was closed by its author without review.

New advisories get the same check every week: the `advisory watch` workflow
([`watch.py`](watch.py)) runs it on the PyPI advisories published in the last 30 days and lists
what it finds for checking by hand. On the 1,182 published in the 160 days to December 3, it
found transformers and nltk and nothing else.

## How it was measured

### PyPI: ranges against fix commits (`pypi_tags.py`, `pypi_code.py`)

1. GitHub's reviewed advisories ([github/advisory-database](https://github.com/github/advisory-database)),
   PyPI packages with a GitHub fix commit: 4,208 (advisory, package, repository) entries.
   TensorFlow is left out (fixes in C++, which the code check cannot read).
2. `pypi_tags.py`: for each release with a git tag, whether the tag contains the fix commit,
   or a commit with its subject or a "cherry picked from" note. Candidates: releases no range
   covers that lack the commit, with a covered release below and a fixed release above, and
   "fixed" versions whose tag lacks the commit. 336 entries had candidates.
3. `pypi_code.py`: the fix's diff, and the changed files at each candidate's tag. A candidate
   lacks the fix when it has at least 80% of the lines the fix removes (3 or more) and at most
   20% of those it adds, while the first release with the commit has 80% of the added lines.

The tags alone were wrong more often than right. The code check could read 275 of the 336
entries, 369 checks counting "left out" and "wrong fixed version" apart: the code showed the
fix already there (a backport) in 207, a fix that only adds lines in 95, and something
unclear in 45. 22 were confirmed. By hand, 6 of those were
dropped (the "fix" was a requirements or `setup.py` pin, or tags of another package were read
as this one's), leaving 16, in 13 advisories, plus nltk (see `pypi_results.json` for why the
study's stricter rule had left it as mixed). Most are old branches of OpenStack, Salt, Zope
and Plone; the five in the table above are the recent ones.

### npm: the same check on published tarballs (`npm_tarballs.py`)

6,242 npm advisories link a fix commit. The check ran on the tarballs from the npm registry,
not on tags. It confirmed one release: @fastify/reply-from 10.0.0, which came out before the
fix the advisory dates to 9.6.0. Most npm packages ship built code (`dist/`) rather than the
source the fix changes, so the lines rarely compare: 3,126 entries came out unclear. The
first run also produced a false positive, remark-html 14.0.0, from reading one of an
advisory's two entries; the script now merges them. npm is not where this method works.

### Reach (`reach.py`)

GitHub code search for each left-out release in `uv.lock`, `poetry.lock` and `*.txt` files;
each result fetched and parsed, counted only when it pins exactly that package and release
(`sentence-transformers==5.13.1` is not transformers 5.13.1). Forks are left out. Only counts
are published here, not the repositories.

## Reproduce

Each script takes a work directory. `pypi_tags.py` and `npm_tarballs.py` read
`<dir>/adb`, a clone of github/advisory-database
(`git clone --depth 1 --filter=blob:none --sparse ...; git sparse-checkout set advisories/github-reviewed`),
and `pypi_tags.py` needs `<dir>/stale/repos/<owner>__<repo>`, a `--bare --filter=tree:0`
clone of each fix repository. `reach.py` uses `gh api` (code search needs a token).
