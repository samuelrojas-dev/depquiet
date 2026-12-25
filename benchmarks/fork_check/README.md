# How often the code tells whether the fix is there

depquiet compares the code of a package that comes from git or a fork with the fix of each advisory
([how](../../docs/not-checked.md#the-code-is-compared-with-the-fix)). It says that the code has the fix, that it lacks
it, that it seems to lack it, or that nobody can tell.

[`measure.py`](measure.py) asks it about published releases, as if each one were a fork with no number, and compares
the answers with what the advisory says of that release. The numbers are from December 24, 2026.

## Result

| The release | Asked | Has the fix | Lacks it | Seems to lack it | Nobody can tell |
|---|--:|--:|--:|--:|--:|
| has the bug | 6,857 | 12 (0.2%) | 3,056 (44.6%) | 817 (11.9%) | 2,972 (43.3%) |
| has the fix | 5,482 | 2,898 (52.9%) | 10 (0.2%) | 8 (0.1%) | 2,566 (46.8%) |
| has the fix, in an older line | 832 | 523 (62.9%) | 9 (1.1%) | 3 (0.4%) | 297 (35.7%) |
| is from before the bug | 552 | 92 (16.7%) | 26 (4.7%) | 14 (2.5%) | 420 (76.1%) |

It gave 7,468 answers, and 7,386 of them (98.9%) say what the advisory says.

- **"Has the fix" takes an alert away, so it is the answer that must not be wrong.** 12 of the 6,857 releases with
  the bug got it. In 10, the files of the fix are, byte for byte, the ones of another release that the advisory says
  does not have the bug: it says two things of the same code. The other 2 do have the fix: a release of an older line
  that got it one day after the newest one, and a tag that moves with its branch.
- **An older line that got a copy of the fix is the nearest thing to a fork.** When the advisory links the commit,
  depquiet saw the fix in 494 of 581 (85%), said that it is missing in 10, and could not tell in 77. When it links
  none: 29 of 251, 2 and 220.
- **18 of the other 5,482 releases with the fix** got "lacks it" or "seems to lack it", which is a false alarm.
- **Code from before the bug gets more false alarms**, 40 of 552. It has none of the lines of the fix either, and in 12
  of the 40 its files are the same as in an affected release.
- **For almost half, nobody can tell.** A scan lists those as not checked.

A scan knows all the releases, and here the one asked about is left out. We asked about the 82 wrong answers again with
nothing left out: 27 are right, for 23 nobody can tell, and 32 are still wrong. None of the 12 gets "has the fix".

| Wrong answers | Advisories | It has the bug | It has the fix | In an older line | From before the bug | Nobody can tell |
|---|--:|--:|--:|--:|--:|--:|
| Go | 169 | 1 of 1,037 | 3 of 819 | 2 of 80 | 3 of 59 | 41.3% |
| npm | 192 | 1 of 1,186 | 4 of 970 | 0 of 141 | 8 of 81 | 48.5% |
| PyPI | 200 | 2 of 1,246 | 1 of 1,017 | 3 of 85 | 7 of 96 | 46.8% |
| RubyGems | 204 | 2 of 1,263 | 4 of 879 | 4 of 199 | 6 of 119 | 44.0% |
| Packagist | 155 | 2 of 1,008 | 1 of 842 | 2 of 225 | 7 of 102 | 38.5% |
| crates.io | 192 | 4 of 1,117 | 5 of 955 | 1 of 102 | 9 of 95 | 53.4% |
| The advisory links the commit | 800 | 10 of 4,941 | 10 of 3,895 | 10 of 581 | 29 of 412 | 40.7% |
| It links none | 312 | 2 of 1,916 | 8 of 1,587 | 2 of 251 | 11 of 140 | 58.0% |

The first six rows are the ecosystems, and the last two are the same advisories by what they link. When one links no
commit, depquiet compares all that the first fixed release changed, and it answers less.

## How it was measured

- **Advisories.** 250 of each ecosystem, picked at random among the ones that GitHub reviewed, published since 2022 and
  with a fixed release: 1,500. It was asked about 1,112. For 359, nothing tells an affected release from a fixed one: the
  code is not on GitHub, for example, or its tags do not say which release they are. 24 have no tag of an affected
  release, and for 5 GitHub did not answer.
- **Releases.** With the bug: the first, the middle one, the last, and 4 at random. With the fix, after all of those:
  the first 2, the last, and 3 at random. With the fix, in an older line: the first, the last, and 3 at random. From
  before the bug: the first and the last.
- **The right answer** is the one that the ranges of the advisory give for that number.
- **The release asked about is left out** of what depquiet knows: it is not compared with itself, and it does not test
  the lines of the fix.
- **The limits come from other samples**: how many of the lines have to be there, and which files count. One rule came
  after a first run on this one. When no commit is known, about 7% of npm's fixed releases got "lacks it", because every
  release changes a number in `package.json`. Now such a change alone does not show that a fix is missing. The rule was
  tried on another sample, and the advisories of this one that link no commit were asked again.

## What it does not tell

- **A release is not a fork.** Somebody can fix the bug in their own way, in another file. depquiet says then that the
  file of the fix is still the old one. This does not count how often that happens.
- **The releases of one advisory are alike**, so these are not 13,723 separate cases. 67 of the 1,112 advisories
  have a wrong answer.
- **Advisories have mistakes**, and here each one counts as a mistake of depquiet.

The answers one by one are not published, because some may be releases that lack a fix that their advisory says they
have. The script gets them again:

```bash
git clone --depth 1 https://github.com/github/advisory-database
python benchmarks/fork_check/measure.py advisory-database Go go.jsonl 250
```

<details>
<summary>All the totals</summary>

**Go**: 250 advisories; not asked, nothing tells an affected release from a fixed one: 57; not asked, no tag of an affected release: 24

| | The release is | Asked | has | lacks | seems to lack | unknown |
|---|---|--:|--:|--:|--:|--:|
| commit, 110 advisories | affected | 671 | 1 (0.1%) | 368 (54.8%) | 31 (4.6%) | 271 (40.4%) |
| commit, 110 advisories | fixed | 535 | 359 (67.1%) | 1 (0.2%) | 2 (0.4%) | 173 (32.3%) |
| commit, 110 advisories | fixed, of an older line | 61 | 52 (85.2%) | 2 (3.3%) | 0 (0.0%) | 7 (11.5%) |
| commit, 110 advisories | before the bug | 46 | 15 (32.6%) | 1 (2.2%) | 1 (2.2%) | 29 (63.0%) |
| releases, 59 advisories | affected | 366 | 0 (0.0%) | 104 (28.4%) | 138 (37.7%) | 124 (33.9%) |
| releases, 59 advisories | fixed | 284 | 87 (30.6%) | 0 (0.0%) | 0 (0.0%) | 197 (69.4%) |
| releases, 59 advisories | fixed, of an older line | 19 | 7 (36.8%) | 0 (0.0%) | 0 (0.0%) | 12 (63.2%) |
| releases, 59 advisories | before the bug | 13 | 1 (7.7%) | 0 (0.0%) | 1 (7.7%) | 11 (84.6%) |

**npm**: 250 advisories; not asked, nothing tells an affected release from a fixed one: 56; not asked, GitHub did not answer: 2

| | The release is | Asked | has | lacks | seems to lack | unknown |
|---|---|--:|--:|--:|--:|--:|
| commit, 151 advisories | affected | 942 | 1 (0.1%) | 429 (45.5%) | 43 (4.6%) | 469 (49.8%) |
| commit, 151 advisories | fixed | 757 | 508 (67.1%) | 1 (0.1%) | 2 (0.3%) | 246 (32.5%) |
| commit, 151 advisories | fixed, of an older line | 81 | 64 (79.0%) | 0 (0.0%) | 0 (0.0%) | 17 (21.0%) |
| commit, 151 advisories | before the bug | 60 | 5 (8.3%) | 5 (8.3%) | 1 (1.7%) | 49 (81.7%) |
| releases, 41 advisories | affected | 244 | 0 (0.0%) | 61 (25.0%) | 74 (30.3%) | 109 (44.7%) |
| releases, 41 advisories | fixed | 213 | 28 (13.1%) | 1 (0.5%) | 0 (0.0%) | 184 (86.4%) |
| releases, 41 advisories | fixed, of an older line | 60 | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 60 (100.0%) |
| releases, 41 advisories | before the bug | 21 | 0 (0.0%) | 0 (0.0%) | 2 (9.5%) | 19 (90.5%) |

**PyPI**: 250 advisories; not asked, nothing tells an affected release from a fixed one: 49; not asked, GitHub did not answer: 1

| | The release is | Asked | has | lacks | seems to lack | unknown |
|---|---|--:|--:|--:|--:|--:|
| commit, 153 advisories | affected | 942 | 1 (0.1%) | 453 (48.1%) | 25 (2.7%) | 463 (49.2%) |
| commit, 153 advisories | fixed | 772 | 503 (65.2%) | 1 (0.1%) | 0 (0.0%) | 268 (34.7%) |
| commit, 153 advisories | fixed, of an older line | 67 | 58 (86.6%) | 3 (4.5%) | 0 (0.0%) | 6 (9.0%) |
| commit, 153 advisories | before the bug | 78 | 15 (19.2%) | 5 (6.4%) | 0 (0.0%) | 58 (74.4%) |
| releases, 47 advisories | affected | 304 | 1 (0.3%) | 87 (28.6%) | 101 (33.2%) | 115 (37.8%) |
| releases, 47 advisories | fixed | 245 | 42 (17.1%) | 0 (0.0%) | 0 (0.0%) | 203 (82.9%) |
| releases, 47 advisories | fixed, of an older line | 18 | 0 (0.0%) | 0 (0.0%) | 0 (0.0%) | 18 (100.0%) |
| releases, 47 advisories | before the bug | 18 | 2 (11.1%) | 2 (11.1%) | 0 (0.0%) | 14 (77.8%) |

**RubyGems**: 250 advisories; not asked, nothing tells an affected release from a fixed one: 45; not asked, GitHub did not answer: 1

| | The release is | Asked | has | lacks | seems to lack | unknown |
|---|---|--:|--:|--:|--:|--:|
| commit, 135 advisories | affected | 830 | 1 (0.1%) | 449 (54.1%) | 17 (2.0%) | 363 (43.7%) |
| commit, 135 advisories | fixed | 546 | 355 (65.0%) | 1 (0.2%) | 0 (0.0%) | 190 (34.8%) |
| commit, 135 advisories | fixed, of an older line | 135 | 112 (83.0%) | 1 (0.7%) | 1 (0.7%) | 21 (15.6%) |
| commit, 135 advisories | before the bug | 93 | 20 (21.5%) | 4 (4.3%) | 1 (1.1%) | 68 (73.1%) |
| releases, 69 advisories | affected | 433 | 1 (0.2%) | 152 (35.1%) | 122 (28.2%) | 158 (36.5%) |
| releases, 69 advisories | fixed | 333 | 115 (34.5%) | 1 (0.3%) | 2 (0.6%) | 215 (64.6%) |
| releases, 69 advisories | fixed, of an older line | 64 | 11 (17.2%) | 0 (0.0%) | 2 (3.1%) | 51 (79.7%) |
| releases, 69 advisories | before the bug | 26 | 8 (30.8%) | 1 (3.8%) | 0 (0.0%) | 17 (65.4%) |

**Packagist**: 250 advisories; not asked, nothing tells an affected release from a fixed one: 95

| | The release is | Asked | has | lacks | seems to lack | unknown |
|---|---|--:|--:|--:|--:|--:|
| commit, 124 advisories | affected | 819 | 2 (0.2%) | 482 (58.9%) | 14 (1.7%) | 321 (39.2%) |
| commit, 124 advisories | fixed | 667 | 459 (68.8%) | 0 (0.0%) | 0 (0.0%) | 208 (31.2%) |
| commit, 124 advisories | fixed, of an older line | 179 | 162 (90.5%) | 2 (1.1%) | 0 (0.0%) | 15 (8.4%) |
| commit, 124 advisories | before the bug | 80 | 19 (23.8%) | 2 (2.5%) | 2 (2.5%) | 57 (71.2%) |
| releases, 31 advisories | affected | 189 | 0 (0.0%) | 44 (23.3%) | 88 (46.6%) | 57 (30.2%) |
| releases, 31 advisories | fixed | 175 | 48 (27.4%) | 1 (0.6%) | 0 (0.0%) | 126 (72.0%) |
| releases, 31 advisories | fixed, of an older line | 46 | 8 (17.4%) | 0 (0.0%) | 0 (0.0%) | 38 (82.6%) |
| releases, 31 advisories | before the bug | 22 | 2 (9.1%) | 1 (4.5%) | 2 (9.1%) | 17 (77.3%) |

**crates.io**: 250 advisories; not asked, nothing tells an affected release from a fixed one: 57; not asked, GitHub did not answer: 1

| | The release is | Asked | has | lacks | seems to lack | unknown |
|---|---|--:|--:|--:|--:|--:|
| commit, 127 advisories | affected | 737 | 4 (0.5%) | 332 (45.0%) | 41 (5.6%) | 360 (48.8%) |
| commit, 127 advisories | fixed | 618 | 333 (53.9%) | 2 (0.3%) | 0 (0.0%) | 283 (45.8%) |
| commit, 127 advisories | fixed, of an older line | 58 | 46 (79.3%) | 1 (1.7%) | 0 (0.0%) | 11 (19.0%) |
| commit, 127 advisories | before the bug | 55 | 3 (5.5%) | 5 (9.1%) | 2 (3.6%) | 45 (81.8%) |
| releases, 65 advisories | affected | 380 | 0 (0.0%) | 95 (25.0%) | 123 (32.4%) | 162 (42.6%) |
| releases, 65 advisories | fixed | 337 | 61 (18.1%) | 1 (0.3%) | 2 (0.6%) | 273 (81.0%) |
| releases, 65 advisories | fixed, of an older line | 44 | 3 (6.8%) | 0 (0.0%) | 0 (0.0%) | 41 (93.2%) |
| releases, 65 advisories | before the bug | 40 | 2 (5.0%) | 0 (0.0%) | 2 (5.0%) | 36 (90.0%) |

</details>
