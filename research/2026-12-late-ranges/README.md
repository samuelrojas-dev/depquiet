# Vulnerable ranges that start too late

A GitHub advisory tells scanners which releases are affected. Most of the time the question is
where the range ends. This study looks at where it **starts**. If an older release already has
the vulnerable code but the range starts later, every scanner that reads the advisory reports
that older release as safe. Dependabot and `npm audit` stay quiet about it.

**Result: 29 advisories whose range leaves out older releases with the same vulnerable code,
confirmed by reading the published packages or release tags and sent to GitHub as corrections on
18 to 20 December 2026.** Fifteen are high severity and two are critical. As of 22 December 2026 GitHub has
applied seven: the five Handlebars corrections, gix and Coraza. A maintainer of the package had
approved each of the first six on its pull request. joi's was also approved by its maintainer and is still open.

The study [*Fixed versions that do not contain the fix*](../2026-12-fixed-versions/README.md)
looked at the other end of the range.

## How it was checked

No project's code was run. Every claim below comes from reading published packages (wheels,
npm tarballs, crates, gems and Go module zips) and the fix commits.

1. **The lines a fix removes are the vulnerable code.** For an advisory that cites its fix
   commits, the lines the fix removes from shipped source files were compared with the newest
   stable release below the range's start. A first pass covered advisories published since
   2025 with one fix commit (1,733), then 2021 to 2024 (980), then advisories with 2 to 6
   commits (1,381). Comparing GitHub's ranges with the PYSEC records on PyPI found a few more:
   mistune and Black.
2. **A tool for it.** The method became
   [`corrections/introduced_late.py`](../../corrections/introduced_late.py). It reports the
   older release and the earliest release that has the removed lines. A finding is *strong*
   when the older release lacks none of the removed lines that the range's first release has.
   Run over every reviewed advisory since 2017 with a range starting above 0 and 1 to 6 fix
   commits (4,636), it gave 296 candidates. It found again the corrections made by hand, and
   five new ones.
4. **Maven, Packagist and NuGet** packages could not be downloaded here, so
   [`introduced_late_tag.py`](../../corrections/introduced_late_tag.py) reads release tags in the
   fix commit's repository instead. Over 4,700 ranges it gave 156 candidates. Most are release
   lines their project no longer supports (Symfony 2.6, TYPO3 8 and 9, Moodle), which were not
   sent; one was a real error (NukeViet).
3. **Every candidate was checked by hand** before anything was sent. Most were not errors
   (see *What was not sent*).

The weekly *fixed in release* workflow now runs `introduced_late.py` over the last 30 days of
advisories. [`introduced_late_checked.json`](../../corrections/introduced_late_checked.json)
records each candidate checked and why.

## The 29 corrections

| Advisory | Package | Severity | Range started at | Code already in | Correction |
|---|---|---|---|---|---|
| [GHSA-6gr4-52w6-vmqx](https://github.com/advisories/GHSA-6gr4-52w6-vmqx) | Go `github.com/rancher/rke` | Critical | 1.4.18 and 1.5.9 | 0.2.0 | [#12974](https://github.com/github/advisory-database/pull/12974) |
| [GHSA-2w6w-674q-4c4q](https://github.com/advisories/GHSA-2w6w-674q-4c4q) | npm `handlebars` | Critical | 4.0.0 | 3.0.0 | [#12911](https://github.com/github/advisory-database/pull/12911) |
| [GHSA-xhpv-hc6g-r9c6](https://github.com/advisories/GHSA-xhpv-hc6g-r9c6) | npm `handlebars` | High | 4.0.0 | 3.0.0 | [#12912](https://github.com/github/advisory-database/pull/12912) |
| [GHSA-xjpj-3mr7-gcpf](https://github.com/advisories/GHSA-xjpj-3mr7-gcpf) | npm `handlebars` | High | 4.0.0 | 1.0.6 or earlier | [#12914](https://github.com/github/advisory-database/pull/12914) |
| [GHSA-ww39-953v-wcq6](https://github.com/advisories/GHSA-ww39-953v-wcq6) | npm `glob-parent` | High | 4.0.0 | 3.1.0 | [#12916](https://github.com/github/advisory-database/pull/12916) |
| [GHSA-rgjp-p5j7-w36x](https://github.com/advisories/GHSA-rgjp-p5j7-w36x) | npm `tar` | High | 7.5.0 | 3.0.0 | [#12917](https://github.com/github/advisory-database/pull/12917) |
| [GHSA-r5fr-rjxr-66jc](https://github.com/advisories/GHSA-r5fr-rjxr-66jc) | npm `lodash` (and `lodash-es`, `lodash-amd`, `lodash.template`) | High | 4.0.0 | 1.0.0 | [#12946](https://github.com/github/advisory-database/pull/12946) |
| [GHSA-2p2x-hpg8-cqp2](https://github.com/advisories/GHSA-2p2x-hpg8-cqp2) | PyPI `litestar` | High | 2.19.0 | 1.0.0a0 | [#12901](https://github.com/github/advisory-database/pull/12901) |
| [GHSA-hm36-ffrh-c77c](https://github.com/advisories/GHSA-hm36-ffrh-c77c) | PyPI `litestar` | High | 2.17.0 | 1.0.0a0 | [#12902](https://github.com/github/advisory-database/pull/12902) |
| [GHSA-h9f9-h6gm-wc85](https://github.com/advisories/GHSA-h9f9-h6gm-wc85) | PyPI `flyto-core` | High | 2.26.2 | 2.5.0 | [#12904](https://github.com/github/advisory-database/pull/12904) |
| [GHSA-7wc2-qxgw-g8gg](https://github.com/advisories/GHSA-7wc2-qxgw-g8gg) | PyPI `authlib` | High | 1.6.5 | 1.6.0 | [#12918](https://github.com/github/advisory-database/pull/12918) |
| [GHSA-3936-cmfr-pm3m](https://github.com/advisories/GHSA-3936-cmfr-pm3m) | PyPI `black` | High | 24.3.0 | 24.1.1 | [#13135](https://github.com/github/advisory-database/pull/13135) |
| [GHSA-x5m4-43jf-hh65](https://github.com/advisories/GHSA-x5m4-43jf-hh65) | crates.io `soroban-fixed-point-math` | High | 1.3.0 | 1.0.0 | [#12905](https://github.com/github/advisory-database/pull/12905) |
| [GHSA-q54r-jf2p-rfr2](https://github.com/advisories/GHSA-q54r-jf2p-rfr2) | crates.io `gix` | High | 0.88.0 | 0.63.0 | [#12919](https://github.com/github/advisory-database/pull/12919) |
| [GHSA-m5q4-q9rr-m3vr](https://github.com/advisories/GHSA-m5q4-q9rr-m3vr) | crates.io `apollo-router` | High | 2.0.0 | 1.53.0 | [#12922](https://github.com/github/advisory-database/pull/12922) |
| [GHSA-3999-5ffv-wp2r](https://github.com/advisories/GHSA-3999-5ffv-wp2r) | crates.io `yamux` | High | 0.13.0 | 0.11.0 | [#12932](https://github.com/github/advisory-database/pull/12932) |
| [GHSA-6rxq-q92g-4rmf](https://github.com/advisories/GHSA-6rxq-q92g-4rmf) | Go `github.com/chainguard-dev/kaniko` | High | 1.25.4 | 1.25.0 | [#12933](https://github.com/github/advisory-database/pull/12933) |
| [GHSA-2qvq-rjwj-gvw9](https://github.com/advisories/GHSA-2qvq-rjwj-gvw9) | npm `handlebars` | Moderate | 4.0.0 | 3.0.0 | [#12913](https://github.com/github/advisory-database/pull/12913) |
| [GHSA-xw65-4hp5-5hc7](https://github.com/advisories/GHSA-xw65-4hp5-5hc7) | npm `handlebars` | Moderate | 4.0.0 | 1.3.0 or earlier | [#12915](https://github.com/github/advisory-database/pull/12915) |
| [GHSA-vxqx-rh46-q2pg](https://github.com/advisories/GHSA-vxqx-rh46-q2pg) | PyPI `litestar` | Moderate | 2.19.0 | 1.0.0a0 | [#12903](https://github.com/github/advisory-database/pull/12903) |
| [GHSA-ccfx-mfmx-2fx9](https://github.com/advisories/GHSA-ccfx-mfmx-2fx9) | PyPI `mistune` | Moderate | 3.2.0 | 3.0.0rc4 | [#12906](https://github.com/github/advisory-database/pull/12906) |
| [GHSA-6269-cqxg-mhhv](https://github.com/advisories/GHSA-6269-cqxg-mhhv) | PyPI `mistune` | Moderate | 3.2.0 | 2.0.0a1 | [#12907](https://github.com/github/advisory-database/pull/12907) |
| [GHSA-pcm8-fqjx-rvx8](https://github.com/advisories/GHSA-pcm8-fqjx-rvx8) | PyPI `nltk` | Moderate | 3.6.7 | 2.0.1 | [#12921](https://github.com/github/advisory-database/pull/12921) |
| [GHSA-6w3j-5fw6-r9vr](https://github.com/advisories/GHSA-6w3j-5fw6-r9vr) | npm `joi` | Low | 17.2.0 | 17.1.1 | [#12965](https://github.com/github/advisory-database/pull/12965) |
| [GHSA-w253-m66g-rx24](https://github.com/advisories/GHSA-w253-m66g-rx24) | Go `github.com/corazawaf/coraza/v3` | Moderate | 3.0.4 | 3.0.0 | [#12975](https://github.com/github/advisory-database/pull/12975) |
| [GHSA-274v-mgcv-cm8j](https://github.com/advisories/GHSA-274v-mgcv-cm8j) | Go `github.com/argoproj/gitops-engine` | Moderate | 0.7.2 (tags) | 0.7.1 | [#12978](https://github.com/github/advisory-database/pull/12978) |
| [GHSA-q24m-6h38-5xj8](https://github.com/advisories/GHSA-q24m-6h38-5xj8) | Go `github.com/ydb-platform/ydb-go-sdk/v3` | Moderate | 3.48.6 | 3.48.5 | [#12979](https://github.com/github/advisory-database/pull/12979) |
| [GHSA-m7hp-ffpv-6jhv](https://github.com/advisories/GHSA-m7hp-ffpv-6jhv) | PyPI `django-cms` | Moderate | 4.0.0 | 3.4.0 | [#12926](https://github.com/github/advisory-database/pull/12926) |
| [GHSA-ccf2-6mf6-j78j](https://github.com/advisories/GHSA-ccf2-6mf6-j78j) | Packagist `nukeviet/nukeviet` | Moderate | 4.6.00 | 4.0.00 | [#12945](https://github.com/github/advisory-database/pull/12945) |

"Or earlier" means the oldest release checked has the code and older ones were not read. Each
pull request names the files and lines compared.

## How much these releases are used

[`corrections/impact.py`](../../corrections/impact.py) lists the releases each correction adds
and sums their downloads where the registry counts downloads by release. On 19 December 2026
(CI run 50521184687):

| Package | Releases left out | Downloads of those releases |
|---|---|---|
| npm `tar` | 98 (3.0.0 to 7.4.4) | 28,970,724 in the last week |
| npm `glob-parent` | 1 (3.1.0) | 8,277,641 in the last week |
| npm `handlebars` | 32 (every release before 4.0.0; 9 of them 3.x) | 240,324 in the last week |
| crates.io `gix` | 29 (0.63.0 to 0.87.1) | 10,663,693 in the last 90 days |
| crates.io `yamux` | 4 (0.11.0 to 0.12.1) | 2,179,369 in the last 90 days |
| crates.io `apollo-router` | 60 (1.53.0 to 1.61.13, with release candidates) | 2,259 in the last 90 days |
| crates.io `soroban-fixed-point-math` | 4 (1.0.0 to 1.2.0) | 1,082 in the last 90 days |

That is about 37.5 million npm downloads a week and 12.8 million crates.io downloads in 90
days of releases that scanners reading these advisories call safe. A download is not a
project: CI systems fetch the same release again and again, so these numbers say how much the
releases are fetched, not how many people use them. PyPI, Go and Packagist publish no counts by
release without an account, so the Litestar, Authlib, Black, mistune, NLTK, django-cms,
flyto-core, kaniko and NukeViet corrections are not counted here. The lodash correction is not
counted either: the releases it adds already get alerts from an earlier advisory. The joi
correction was sent after this count.

## How these errors happen

- **The range follows the release the reporter tested.** NLTK's closure walk is the same in
  2.0.1, 3.0.0, 3.5 and 3.6.6; the range started at 3.6.7. Authlib's own advisory text says the
  bug appeared in 1.6.0, but the range started at 1.6.5.
- **A refactor moved the code, and the review took the move for the start.** In 2024 the
  glob-parent range was moved to start at 4.0.0, where the regex first appears as the
  `enclosure` variable. The commit that added it is titled "hoist regexps and strings for
  performance gains": 3.1.0 already ran the same regex inline. Black's range was set to 24.3.0
  after another correction, but 24.1.1 already builds the cache file name the same way.
- **A release line kept getting releases without the fix.** NukeViet 4.5.14 was tagged in
  November 2026, after the fix and after 4.6.00, and still trusts `X-Forwarded-For`.
- **A package was renamed and one name was left out.** joi 17.1.1 was published as both
  `@hapi/joi` and `joi`. GHSA-6w3j-5fw6-r9vr covers it under `@hapi/joi` but starts the `joi`
  range at 17.2.0, though the two have the same code.
- **The range starts at the current major.** lodash's `_.template` imports sink
  (GHSA-r5fr-rjxr-66jc) is in lodash 1.0.0, 2.4.2 and 3.10.1 and in the first release of
  lodash-es, lodash-amd and lodash.template; the range started at 4.0.0. Those older releases
  already get alerts from an earlier `_.template` advisory (GHSA-35jh-r3h4-6jhm), so this one
  adds a reason, not a first alert.
- **Only the newest release line is listed.** Handlebars 3.x is still on npm under the `legacy`
  tag. Apollo Router 1.x had releases until March 2026, django-cms 3.11 until May 2026. yamux
  0.12.1 has over 12 million downloads on crates.io. None of these lines has a fix.
- **A fork's earlier releases are left out.** Chainguard's kaniko has the same extraction code
  from v1.25.0, its first release under its own Go module path. The range started at v1.25.4.
  The Go vulnerability database copies that range (GO-2026-4580), and `govulncheck` reads it, so
  an edit was suggested there too ([golang/vulndb#7157](https://github.com/golang/vulndb/issues/7157)).
- **The vulnerable code has been there from the start.** Litestar's CORS regex, its
  rate-limit key and its file store key are already in 1.0.0a0, the first Litestar release on
  PyPI, and unchanged in the 2.x releases checked. node-tar's pax parser, with the author's
  comment `// XXX Values with \n in them will fail this.`, is the same in 3.0.0, 3.2.3, 4.4.19,
  5.0.0, 6.2.1 and 7.4.4.

## The Go and Rust databases

The same check was run on 20 December 2026 over the two databases that keep their own records:

- **RustSec** (read by `cargo audit`): 122 records with a late start and a fix commit gave two
  candidates (`zip` and `vmm-sys-util`). Both were wrong: the vulnerable code arrives in the
  release where the range starts. None of the crates.io corrections above is in RustSec.
- **The Go vulnerability database** (read by `govulncheck`): 870 records with a late start and a
  fix commit gave 16 strong candidates. Six are real and new:
  - rke, Coraza and ydb-go-sdk (in the table above), where GitHub has the same start.
  - chi. GitHub's GHSA-vrw8-fxc6-2r93 starts v5 at the first release, but GO-2025-3770 starts it
    at 5.2.1, though v5.0.0 to v5.2.0 have the same `fmt.Sprintf("//%s%s", r.Host, path)`
    redirect. Neither database lists the old module path `github.com/go-chi/chi`, whose v1.5.1
    to v1.5.5 have that code too
    ([#12973](https://github.com/github/advisory-database/pull/12973)).
  - Argo CD's gitops-engine. No tag has the fix, which is only in pseudo-versions. GitHub's range
    left out the v0.7.1 tag, though the pull request that set it meant to include it. GO-2025-3437
    has only `introduced: 0.7.2`, so `govulncheck` flags no pseudo-version from before the fix,
    which is how Argo CD and other projects depend on it.
  - nebula-mesh (Go only). Its module path changed in v0.3.6, and GO-2026-5987 starts the new
    path at 0.4.0.

  Kaniko was already known. Eight were wrong: OpenTelemetry Go, otelgrpc, Hugo, Nezha and SpiceDB,
  where the feature is new in the first affected release; Nebula, where the cited commit is a
  large refactor; Mailpit, whose older releases are covered by an earlier advisory; and a second
  ydb-go-sdk record, whose bug commit is in the first affected release. Rancher's Steve lists only
  its supported release lines and was not sent.

Edits were suggested to the Go database for chi, rke, Coraza, gitops-engine, ydb-go-sdk and
nebula-mesh ([#7161](https://github.com/golang/vulndb/issues/7161) to
[#7166](https://github.com/golang/vulndb/issues/7166)).

## The copies on PyPI

The PyPI JSON API, which pip-audit reads, reports the union of GitHub's ranges and the PYSEC
records. For two of the Litestar advisories (GHSA-2p2x and GHSA-vxqx), the PYSEC record already
starts at 0, so pip-audit flags the old releases while Dependabot does not. For Litestar's
GHSA-hm36 and Authlib's GHSA-7wc2, PYSEC has the same late start as GitHub, so neither tool
flags Litestar 2.0 to 2.16 or Authlib 1.6.0 to 1.6.4.

## What was not sent

A matching line is a reason to look, not proof. Most candidates were not errors:

- **The bug needs code added in the first affected release.** cross-spawn's GHSA-m6qr came
  with new regular expressions in 7.0.4, as the advisory says. file-type decompresses ZIP
  entries only from 20.0.0, OpenTelemetry Go's multi-value baggage path appears in 1.36.0,
  minimatch's `optimizationLevel` in 7.0.0, addressable's `hostname` in 2.3.5, and the
  @fastify/static branch the traversal reaches in 8.0.0.
- **The older release is a fixed release of another range.** Mongoose 8.24.15, Kyverno 1.15.20
  and net-imap 0.3.10 are fixed releases of lines the advisory already lists.
- **Project policy.** Django's advisories list only supported release lines, so older lines are
  left out on purpose. Those were not sent.
- **Not sure enough.** django-cms 4.1 has the same unscoped lookup as GHSA-79vf, but its response
  renders no plugin content, so the disclosure may not apply. undici, mysql, ESPHome and
  fast-xml-parser were also left unsent for the same reason.

## Limits

- Only advisories that cite their fix commits can be checked this way, and a fix that only adds
  code (fewer than 3 removed source lines) gives nothing to compare.
- The tool reads the newest stable release below the range's start and, by binary search, the
  earliest one with the lines. It does not read every release in between.
- Maven, Packagist and NuGet are read from git tags, which are not the published packages.
- 29 corrections are counted here and seven are merged (22 December 2026). The count is what this study claims,
  not what GitHub has accepted. [`corrections/README.md`](../../corrections/README.md) records each
  one's status as it changes.

## A mistake of ours

The first correction for Black (GHSA-3936-cmfr-pm3m) moved the start from 24.3.0 to 24.2.0, but the
code is in 24.1.1 too. It was found on December 22, 2026, while answering a question on the pull
request, and sent again as #13135. After that, the release just before each new start was checked
in the 20 other corrections that move a start to a given release. In all of them it either lacks the
vulnerable code or is already covered by another range.

## Reproduce

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/github/advisory-database adb
git -C adb sparse-checkout set advisories/github-reviewed
python corrections/introduced_late.py adb --since 2017-01-01 --out candidates.json
```
