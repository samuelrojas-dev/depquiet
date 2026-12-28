# Advisory corrections

Advisories whose version range is wrong: it leaves out releases that still have the
vulnerable code, so every scanner that reads the advisory (Dependabot, pip-audit, osv-scanner,
Trivy, Grype) reports those releases clean, or it names a package or fixed release that
does not match the registry. Each one here was found by the
[range study](../benchmarks/range_check/README.md), checked by hand against the advisory's fix
commit and the published releases, and sent to GitHub as a correction to its advisory database.

`depquiet` checks your lockfiles against them on every run and names the
release to upgrade to. Corrections GitHub has merged are kept here for the record and are no
longer reported, since the scanners already alert on them.

## Status (December 28, 2026)

186 corrections: 25 merged, 6 closed, 155 open. Three of them add a PyPI package that ships the
vulnerable Java code but that the advisory does not name: `pyspark` (GHSA-jwp6-cvj8-fw65, high),
`apache-flink-libraries` (GHSA-2f54-v4hm-fx73, high) and `h2o` (GHSA-qmcv-hh7c-3m56). browser-use's
GHSA-4vv7-w5fq-6r65 (high) names npm for a bug in the PyPI package. Four more leave out a package that has
the vulnerable code: Langflow's GHSA-8qpj-27x8-pwpq (critical) names only `langflow`, and the code is also in
`lfx` and `langflow-base`; the three youki ones, GHSA-j26p-6wx7-f3pw, GHSA-vf95-55w6-qmrf and
GHSA-4g74-7cff-xcv8 (high), name only the `youki` program, and the code is in `libcontainer`, the Rust
library it is built on (Snyk already lists that one). GitHub applied two on December 28, Tinyauth's
GHSA-3q28-qjrv-qr39 (high) and GHSA-xg2q-62g2-cvcm: until then they also flagged the fixed version. It applied four on December 23:
joi's GHSA-6w3j-5fw6-r9vr and Black's GHSA-3936-cmfr-pm3m, both approved by a maintainer first,
Grafana's GHSA-q53q-gxq9-mgrj and MinIO's GHSA-2pxw-r47w-4p8c. It applied three on December 22 (Scrapy's
GHSA-h7wm-ph43-c39p, Coraza's GHSA-w253-m66g-rx24 and http4k's GHSA-p28p-j94q-pg32, after http4k
corrected its own advisory). Twelve sent that day name a Go version or path that does not exist: four Grafana
advisories use the prefix `0.0.0-` where Go uses `1.9.2-0.`, and five (three MinIO, one of them
exploited according to CISA, OpenShift's apiserver-library-go and devfile's registry-library) give
a date with no commit, so their ranges match no real version; two Tinyauth ones flagged the
fixed version; and Zitadel's GHSA-mwmh-7px9-4c23 puts a version under a `/v2` path Go rejects. GitHub applied seven on December 21: the five
Handlebars ones, gix's GHSA-q54r-jf2p-rfr2 and LiquidJS's GHSA-9r5m-9576-7f6x. (One of them,
#12915, shows as closed: GitHub closed it by mistake and applied the change directly.) The 22 added on December 18 start too late:
the range leaves out older releases that have the same vulnerable code, checked in the published
packages. Litestar's GHSA-2p2x-hpg8-cqp2 (high) and GHSA-vxqx-rh46-q2pg start at 2.19.0 and
GHSA-hm36-ffrh-c77c (high) covers only 2.17.0, though the code is in every release from 1.0.0a0;
flyto-core's GHSA-h9f9-h6gm-wc85 (high, unauthenticated command execution) starts at 2.26.2, though
the unauthenticated `/mcp` route is there from 2.5.0; soroban-fixed-point-math's GHSA-x5m4-43jf-hh65
(high) starts at 1.3.0, though the rounding code is in 1.0.0; mistune's GHSA-ccfx-mfmx-2fx9 and
GHSA-6269-cqxg-mhhv start at 3.2.0, though the code is there from 3.0.0rc4 and 2.0.0a1; and Black's
GHSA-3936-cmfr-pm3m (high) starts at 24.3.0, though the code is there from 24.1.1. Five Handlebars advisories start
at 4.0.0, though 3.x (still on npm as `legacy`) has the same code: GHSA-2w6w-674q-4c4q (critical),
GHSA-xhpv-hc6g-r9c6 (high) and GHSA-2qvq-rjwj-gvw9 from 3.0.0, and GHSA-xjpj-3mr7-gcpf (high) and
GHSA-xw65-4hp5-5hc7 in every release. glob-parent's GHSA-ww39-953v-wcq6 (high) was moved to start at
4.0.0 in 2024 because the `enclosure` variable first appears there, but that commit only hoisted the
regex: 3.1.0, the version chokidar 2.x uses, runs the same regex inline. node-tar's GHSA-rgjp-p5j7-w36x
(high) starts at 7.5.0, though its naive pax parse is in every release from 3.0.0; Authlib's
GHSA-7wc2-qxgw-g8gg (high, `alg: none` accepted) starts at 1.6.5, though the advisory itself says
1.6.0 (PYSEC has the same range); gix's GHSA-q54r-jf2p-rfr2 (high) starts at 0.88.0, though the
unfiltered reads are there from 0.63.0. Two more were found by `introduced_late.py`: NLTK's
GHSA-pcm8-fqjx-rvx8 starts at 3.6.7, though the same closure walk is in every release from 2.0.1,
and Apollo Router's GHSA-m5q4-q9rr-m3vr (high) leaves out 1.53.0 to 1.61.13, which have the same
cost code as 2.0.0. A run over the whole history added django-cms's GHSA-m7hp-ffpv-6jhv, whose
site-less permission cache is also in 3.4.0 to 3.11.11, yamux's GHSA-3999-5ffv-wp2r (high), whose
unbounded frame queue is also in 0.11.0 to 0.12.1, and Chainguard kaniko's GHSA-6rxq-q92g-4rmf
(high), whose extraction code is the same from v1.25.0. On December 19, `introduced_late_tag.py`
added NukeViet's GHSA-ccf2-6mf6-j78j: the forwarded-IP trust is in every 4.x release before
4.6.01, including 4.5.14, tagged after the fix. A check by hand of the npm ranges that start
at a new major added lodash's GHSA-r5fr-rjxr-66jc (high): the `_.template` imports sink is in
lodash from 1.0.0, not 4.0.0, and in every release of lodash-es, lodash-amd and lodash.template;
those older releases already get alerts from GHSA-35jh-r3h4-6jhm. On December 20 it added
joi's GHSA-6w3j-5fw6-r9vr: npm `joi` 17.1.1 has the same `lib/messages.js` as 17.2.0, where the
`joi` range starts. The same day a pass of the late-range check over the Go vulnerability
database found three more, each sent to both databases: chi's GHSA-vrw8-fxc6-2r93 leaves out
`github.com/go-chi/chi` v1.5.1 to v1.5.5 (and GO-2025-3770 starts v5 at 5.2.1), rke's
GHSA-6gr4-52w6-vmqx (critical) starts at 1.4.18 and 1.5.9 though every release from 0.2.0 stores
the credentials the same way, and Coraza's GHSA-w253-m66g-rx24 starts at 3.0.4 instead of 3.0.0. Two more followed: Argo CD's
gitops-engine (GHSA-274v-mgcv-cm8j leaves out the v0.7.1 tag and had a malformed fixed version;
GO-2025-3437 flags nothing before 0.7.2) and ydb-go-sdk (GHSA-q24m-6h38-5xj8 starts at 3.48.6;
3.48.5 has the same code).
The 18 added on December 17 name a fixed
version that does not contain the fix, checked against the published packages: Signal K Server's
GHSA-93jc-vqqc-vvvh says 2.9.0 (2024) for a fix first shipped in 2.19.0-beta.5, NestJS's
GHSA-wf42-42fg-fg84 says `@nestjs/platform-fastify` 11.1.16 for a fix in `@nestjs/core`
11.1.17, MLflow's GHSA-65h7-c7c4-mghx says 3.9.0 for a fix first shipped in 3.10.0, and three critical
ExecuTorch advisories (PyTorch) say 0.7.0: GHSA-84m3-f99p-cqx5's fix first ships in 1.1.0,
GHSA-hj95-mhgf-jxc4's and GHSA-xc7w-r669-48pf's in 1.0.0. Three more were found by
`fixed_in_release.py`: pyLoad's GHSA-r44w-v6gf-x3p6 (high) says 0.5.0b3.dev101 for a fix first
shipped in 0.5.0b3.dev102, changedetection.io's GHSA-mw8m-398g-h89w says 0.53.7 for a fix first
shipped in 0.54.1, and MLflow's GHSA-46r5-x6jq-v8g6 says 3.11.0rc0 for a fix first shipped in
3.11.0rc1. Then, from 2025: OpenStack Ironic's GHSA-q3m2-crgq-5p3q copies
OSSA-2025-001's 24.1.3, 26.1.1 and 29.0.1, releases that came out before the fix (first in 24.1.4,
26.1.2 and 29.0.2); SGLang's GHSA-9w53-xr52-mwgj says 0.5.4 for a fix first shipped in
0.5.4.post1; pyLoad's GHSA-cjjf-27cc-pvmv (high) says 0.5.0b3.dev91 for a fix first shipped in
0.5.0b3.dev94. With Go, crates.io and RubyGems added to the script: LF Edge eKuiper's
GHSA-rj4j-2jph-gg43 (critical) says 2.3.0 for a fix first shipped in 2.3.1; Mattermost Calls'
GHSA-gmx5-frv9-9m9f says 1.10.0, which its CVE lists as affected, for a fix first in 1.11.0;
PinchTab's GHSA-j65m-hv65-r264 says 0.8.5, but the module proxy's v0.8.5 predates the fix (the
GitHub tag was moved later), first in 0.8.6; and GHSA-hfpq-x728-986j (high) names the
`netavark` crate for a bug in `aardvark-dns`. From the release-tag check: http4k's GHSA-p28p-j94q-pg32 (high) calls the public
5.42.0.0 (2024) fixed, though no public 5.x has the fix, and protobuf-maven-plugin's
GHSA-j2pc-v64r-mv4f says 3.10.2 for a fix first shipped in 3.10.3. The 36 added on December 16 do not match the
package's registry: MLflow's GHSA-gqch-g4w5-7qcw lists npm `mlflow`, an
unrelated Node.js client, instead of the PyPI package; llama-index-vector-stores-duckdb's
GHSA-6mcc-q3mg-3qg6 uses llama-index's version numbers, so no release of the package is in
range; praisonaiagents' GHSA-ffp3-3562-8cv3 and pyload-ng's GHSA-8w3f-4r8f-pf53 name a fixed
version the package never had (a praisonai version, and the version of a userscript), so
every release, fixed ones included, stays flagged; and two critical Enclave sandbox escapes,
GHSA-grmc-r8vw-226r and GHSA-6mpw-63xj-mghh, name only `enclave-vm`, which stopped at 2.7.0
when the package was renamed to `@enclave-vm/core`; three OneUptime advisories,
GHSA-p5g2-jm85-8g35, GHSA-wvh5-6vjm-23qh and GHSA-gcg3-c5p2-cqgg, name npm `oneuptime`, the project's old JS SDK,
instead of `@oneuptime/common`, where the code ships; and Exiv2's GHSA-38h4-fx85-qcx7 uses
libexiv2's version numbers for the PyPI `exiv2` package; Apache Airflow's GHSA-46c3-5xc5-wwhv
names `airflow`, a 2018 placeholder, so no `apache-airflow` user is alerted; and Backend.AI's
GHSA-ww28-4m4v-cq4j names only the `backend.ai` meta-package, last released in 2022, while
the fix is in `backend.ai-manager`; and OpenStack Ironic's GHSA-54w4-233h-x86g names
`ironic-python-agent`, which never had the advisory's versions, instead of `ironic`; and 21 FUXA advisories (8 critical) name npm `fuxa-server`, which had one release in 2023,
instead of `@frangoteam/fuxa` and `@frangoteam/fuxa-min`, the packages FUXA is installed from;
three of them also stop at that release although the fix is in 1.3.2; DbGate's GHSA-h535-j5hr-mv56
names npm `dbgate`, which stopped at a 2024 alpha, instead of `dbgate-api`, where the code ships;
and Microsoft APM's GHSA-q5pp-gvjg-h7v4 names PyPI `apm`, an unrelated Ansible tool, instead of
`apm-cli`. depquiet reports MLflow, duckdb,
`@enclave-vm/core` below 2.15.0, `@oneuptime/common` and the `exiv2` wheels that bundle
libexiv2 0.28.1 to 0.28.4, `apache-airflow` below 2.10.3 and `backend.ai-manager` below
25.15.6 or from 25.16.0rc1 below 25.19.0, `ironic` in the four ranges of OSSA-2026-010, both FUXA packages in each advisory's range, `dbgate-api` below 7.1.9 and `apm-cli` from
0.5.4 below 0.13.0; the praisonaiagents and pyload-ng corrections only fix the
fixed version, so it adds no alert for them. The 26 added on December 12 and 13 are
advisories that name no fixed release (see *Advisories that name no fixed release* in the
[study](../benchmarks/range_check/README.md)). The 6 closed ones add releases no
one can install from the registry: nukeviet's GHSA-64rr-pp78-62ww and GHSA-x45f-j34v-75xm
and dolibarr's GHSA-7fg5-vc77-69fp (tags Packagist never listed; GitHub closed the first on
December 10 and I withdrew the other two), and gogs' GHSA-vgjm-2cpf-4g7c,
GHSA-vgvf-m4fw-938j and GHSA-x9p5-w45c-7ffc (proxy.golang.org returns 404 for v0.13.4 to
v0.14.2; withdrawn December 11). `installable.py` now checks every open correction against
its registry each week (see the [study](../benchmarks/range_check/README.md)). 17 were confirmed on the pull request by a
maintainer of the package. Twelve are someone else's pull requests that the study confirmed:
nltk (#10796), Exiv2 (#12323, whose ranges match the libexiv2 each wheel bundles), Apache
Airflow (#10136) and Backend.AI (#12697, whose fixed versions match the release tags that
contain the fix) Microsoft APM (#9338), NestJS (#12393), MLflow (#10800), and five that name the right package
in the wrong registry: mcp-remote (#13057, critical), Open WebUI (#10799, #10802 and #10803) and
MLflow (#9154); the others were sent by the study.

| Ecosystem | Corrections |
|:--|--:|
| Packagist (PHP) | 17 |
| Go | 39 |
| PyPI | 67 |
| npm | 44 |
| crates.io | 7 |
| Maven | 7 |
| RubyGems | 1 |

## Files

- `corrections.json`: the curated source. One entry per advisory: the corrected `affected`
  list proposed to GitHub, the pull request, a one-line note on what is wrong, the fix
  commits, whether a maintainer confirmed it, and GitHub's range at the last check.
- `osv/DEPQUIET-<GHSA id>.json`: one [OSV](https://ossf.github.io/osv-schema/) record per
  correction. `upstream` names the GitHub advisory it corrects, `affected` is the corrected
  list, and `database_specific` holds the status and GitHub's own range, so a tool can tell
  which releases only the correction covers. A merged or closed correction carries OSV's
  `withdrawn` field, dated the day it ended, so a tool reading the feed stops alerting on it.
- `osv/all.zip`: the same records in one archive, the layout OSV.dev uses for its exports.
- `applications.py`: PHP applications whose advisories name something no lockfile holds
  ([docs](../docs/applications.md)). It counts those advisories, builds the list of
  repositories depquiet recognizes, and checks that each application still writes its version
  where depquiet reads it. The weekly *applications* workflow runs it.
- `registry_names.py`: compares each recent GitHub advisory with its package's registry
  (PyPI, npm, crates.io, RubyGems) and lists the ones whose range flags every release
  although it names a fix, flags none because it starts above every release, or names a
  package the registry links to another repository. These are candidates to check by hand;
  `registry_names_checked.json` records what each checked one turned out to be. The weekly
  *registry names* workflow runs it over the last 30 days of advisories.
- `fixed_in_release.py`: for each recent GitHub advisory on PyPI, npm, Go, crates.io or
  RubyGems that cites one fix commit, reads the commit's diff and the published package of the version the advisory
  calls fixed. It lists the ones whose fix was committed after that release came out, and
  the ones whose fixed release lacks the lines the fix adds while a later release has them
  (with the first release that does). It finds again the Signal K Server, ExecuTorch,
  MLflow, Streamlit and scim-patch corrections that were made by hand before it was written. A fix in compiled code, or of one or two lines,
  can only be judged by its date. `fixed_in_release_checked.json` records the checked ones;
  the weekly *fixed in release* workflow runs it over the last 30 days of advisories.
- `fixed_in_tag.py`: the same question for Maven, Packagist and NuGet, read from the release
  tag in the fix commit's repository (Maven Central refuses this tool's requests, and
  Packagist and NuGet are not reachable from every place it runs). The tag counts as fixed
  when the commit is in it, or when most of the lines the fix adds are (a backport). A tag is
  not the published package, so every finding is checked by hand; the 2025 and 2026 run
  (1,030 Maven, 1,409 Packagist and 1,325 NuGet entries) found 64 candidate entries, two of them real
  errors, and `fixed_in_tag_checked.json` records each outcome. The weekly workflow runs it
  after `fixed_in_release.py`.
- `introduced_late.py`: the other end of the range. For each GitHub advisory on PyPI, npm, Go,
  crates.io or RubyGems that cites one to six fix commits, it reads the lines the fixes remove
  (the vulnerable code) and the published package of the newest stable release below each
  range's start. It lists the ranges whose older release already has most of those lines,
  with the earliest release that has them. A match is a candidate, not a verdict: the bug
  can need code added later (cross-spawn's GHSA-m6qr-m48x-3xhh came with new regexes in 7.0.4).
  It finds again the Litestar, flyto-core, Handlebars, glob-parent, node-tar, Authlib and gix
  corrections made by hand on December 18, 2026. `introduced_late_checked.json` records the
  checked ones; the weekly *fixed in release* workflow runs it over the last 30 days.
- `introduced_late_tag.py`: the same check for Maven, Packagist and NuGet, read from release tags
  in the fix commit's repository (as `fixed_in_tag.py` does). Over every reviewed advisory since
  2017 it gave 156 candidates; most are old release lines a project no longer supports (Symfony
  2.6, TYPO3 8 and 9, Moodle 2 and 3). A cited commit can also be the one that brought the bug in
  (hutool's GHSA-m5hf-m3r2-xq53), which makes the older tag look affected.
- `pr_audit.py`: reads the advisory file in every open pull request and compares its packages and
  ranges with the record. `pr_audit_known.json` explains the ones that differ; signalk-server's (#12866)
  still has the old 2.9.0 row next to the new one. The weekly *correction impact* workflow runs it.
- `go_versions.py`: asks proxy.golang.org which version each commit named in a Go range really
  has, and says whether the listed one makes scanners miss vulnerable versions or keep flagging the
  fixed one. `go_versions_checked.json` lists what was found on December 22, 2026 and what was
  sent. The weekly *fixed in release* workflow runs it over the last 30 days.
- `twin_names.py`: for each advisory that names two or more packages in one ecosystem, the
  stable versions published under both names that one name's range covers and the other leaves
  out, with the two published artifacts compared file by file (strong when at least 90% of the
  files are identical). Over every reviewed advisory on December 20, 2026 it found 232 such
  versions-in-common, almost all different packages that happen to share version numbers, and
  one strong case: npm `joi` 17.1.1, sent as GHSA-6w3j-5fw6-r9vr's correction. The weekly
  *fixed in release* workflow runs it over the last 30 days.
- `build.py`: writes the files above and the copy depquiet ships
  (`src/depquiet/data/advisory_corrections.json`). `--refresh` first re-reads each advisory
  and pull request from GitHub; the weekly advisory watch reports what changed.

## Using it without depquiet

The records are plain OSV. A release is left out by GitHub, and covered only by the
correction, when it is inside `affected` and outside `database_specific.upstream_affected`.
Read `upstream_affected` the way Dependabot does: the OSV range, limited by
`last_known_affected_version_range` when it is present.

## What this is not

A correction says the range is wrong, not that your project is exposed: that depends on
whether your code reaches the vulnerable function (for transformers, 0 of 2,138 repositories
did). And it is only as complete as the study: advisories without a fix commit, or whose fix
cannot be compared with the release files, are not checked.

## License

The data in this folder (`corrections.json` and the OSV records) is licensed under
[CC BY 4.0](LICENSE.md): use it for anything, including commercially, as long as you credit
"depquiet advisory corrections" with a link to this folder. It includes summaries and ranges
from the [GitHub Advisory Database](https://github.com/github/advisory-database), which is
also CC BY 4.0. The code (`build.py`) is MIT, like the rest of depquiet.

