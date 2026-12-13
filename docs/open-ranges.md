# Open ranges (`--open-ranges`)

When an advisory comes out before there is a fix, GitHub ends its range at the release that
was current (`last_affected`) and names no fixed release. From then on every scanner reports
each later release clean, whether it has the fix or not.

Often the fix did ship in the next release and the range was simply never updated. Sometimes
it shipped releases later, or never. On December 12 and 13, 2026 the range study confirmed 13
such advisories by hand: lmdb 0.98 to 2.0.0 (five CVEs), scrapy 2.16.0 to 2.19.0, flash-attn
2.8.3.post1, clearml 1.14.2, mage-ai 0.9.74 to 0.9.76, locutus 2.0.12 and wish 1.4.8
([corrections](../corrections/README.md), [method](../benchmarks/range_check/README.md#advisories-that-name-no-fixed-release)).
Nothing in the advisory tells the two cases apart. Two more came from this check's own leads
on 10 large organizations: torch 2.7.0 to 2.9.1 and liquidjs 10.25.0.

```bash
depquiet --open-ranges                  # leads in this project's lockfiles
depquiet org microsoft --deep --open-ranges
```

`--open-ranges` lists the locked releases that came out within a year of such a range's end,
at most the first 15 releases. They are leads to check against the package's release notes,
never findings: depquiet does not call them vulnerable, and `--fail-on-findings` does not count
them. Releases further out are counted, not listed; `--json` lists every one. For Python,
`--range-check` then reads the installed code and says whether the fix is in.

## What is in the list

`src/depquiet/data/open_ranges.json` ships with depquiet, so the check is offline. It is built
by [`corrections/open_ranges.py`](../corrections/open_ranges.py) from GitHub's reviewed
advisories and the registries (PyPI, npm, crates.io, RubyGems, Packagist, the Go proxy and
Maven Central). An advisory is left out when:

- it names a fixed release above the open range: the open range is an old branch (Angular's
  18.x while 19.x and later are fixed, async-http-client's 2.x beside a fixed 3.x);
- the registry has no regular release above the range;
- a commit naming the advisory is in the very next release (186 advisories, found by the range
  study's git search), or a correction already covers it
  ([`open_ranges_checked.json`](../corrections/open_ranges_checked.json)).

On December 13, 2026: 1,718 advisories (PyPI 418, Packagist 450, Maven 315, npm 248, Go 211,
crates.io 68, RubyGems 9).

## Why it is off by default

Measured on 3,072 lockfiles in 10 large organizations' active repositories:

| Rule | Leads | Repositories |
|:--|--:|--:|
| Every locked release past such a range | 1,912 | |
| Only the year after the range ended | 904 | 162 |
| Also leaving out old branches, and at most 15 releases | 361 | 132 |
| Also the advisories known to be fixed in the next release (final list) | 227 | 106 |

Before the last row, the largest group was pyjwt's GHSA-gvp8-978c-rx2q (80 leads): its 2.14.0
changelog records the fix, and 2.14.0 is the release right after the range. That is the common
case, and the list cannot see it unless a commit names the advisory. So the check stays off
unless asked: depquiet's default output only says what it can show.
