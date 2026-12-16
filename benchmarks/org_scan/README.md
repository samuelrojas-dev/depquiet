# What scanners miss in large organizations' open source

`depquiet org --deep` (0.93.1) run over the public repositories of 85 large organizations on
December 12, 2026. It asks the two questions a scanner cannot answer: does a locked release
sit in a range an advisory got wrong, and does Dependabot actually refresh the lockfile?

## Result

| | |
|:--|--:|
| Organizations | 85 |
| Active repositories (pushed in the last 60 days, at most 100 per organization, no forks, not archived) | 5,138 |
| Repositories with at least one lockfile | 3,364 |
| Lockfiles read (every one outside test fixtures and vendored folders, requirement files included) | 13,455 |
| Repositories not checked | 0 |
| **Lockfiles on a release every scanner reports clean, though the advisory's range is wrong** | **93** (113 advisory matches) |
| Repositories with such a lockfile | 63, in 27 GitHub organizations of 21 companies and projects |
| `uv.lock` files that Dependabot's version updates never refresh (its config lists `pip`, not `uv`; see the note below) | 8 |
| Lockfiles that are not valid files at all | 2 |

The 113 matches by advisory:

| Advisory | Package | Locked releases the range leaves out | Lockfiles | Repositories |
|:--|:--|:--|--:|--:|
| [GHSA-x9r9-c232-4q39](https://github.com/advisories/GHSA-x9r9-c232-4q39) (high) | transformers | 5.9.0 to 5.16.1 (fix in 5.17.0) | 60 | 38 |
| [GHSA-9r6g-266r-89x4](https://github.com/advisories/GHSA-9r6g-266r-89x4) (high) | nltk | 3.9.4 to 3.10.2 (fix in 3.10.3) | 11 | 11 |
| [GHSA-vqwp-45wm-r9r5](https://github.com/advisories/GHSA-vqwp-45wm-r9r5) (low) | streamlit | 1.53.1 to 1.58.0 (palette fix in 1.59.0) | 10 | 9 |
| [GHSA-ff77-26x5-69cr](https://github.com/advisories/GHSA-ff77-26x5-69cr) | tomcat-embed-core | 9.0.x below 9.0.76 | 2 | 1 |
| [GHSA-926x-3r5x-gfhw](https://github.com/advisories/GHSA-926x-3r5x-gfhw) | langchain-core | 0.3.83 (Dependabot's bound only; pip-audit flags it) | 2 | 2 |
| [GHSA-6c4r-fmh3-7rh8](https://github.com/advisories/GHSA-6c4r-fmh3-7rh8) | vllm | 0.18.x (fix in 0.19.0) | 2 | 2 |
| [GHSA-9q62-r72g-pvv7](https://github.com/advisories/GHSA-9q62-r72g-pvv7) and four more (critical, high) | lmdb | 0.98 to 2.0.0 (fix in 2.1.0) | 5 (each matches all five) | 4 |
| [GHSA-7g5w-pq96-8c5w](https://github.com/advisories/GHSA-7g5w-pq96-8c5w) (high) | flash-attn | 2.8.3.post1 (fix in 2.8.3.post2) | 1 | 1 |

Each range was checked against OSV.dev on the day of the run: all were still wrong. The lmdb and flash-attn ones are advisories that name no fixed release, found the same day (see the [range study](../range_check/README.md#advisories-that-name-no-fixed-release)). The
corrections are proposed to GitHub's advisory database
([corrections](../../corrections/README.md)); until they are merged, pip-audit, Dependabot and
every tool that reads the advisory report these releases clean.

## Who can reach the bug

A wrong range says a release has the vulnerable code, not that a project calls it. Each
repository with a transformers or nltk finding was read with the profiles of
[`../range_check/reach_code.py`](../range_check/reach_code.py) (its Python files and
notebooks, at the default branch):

| Advisory | Lockfiles | Import the package | Use the API | Make the call that reaches the bug |
|:--|--:|--:|--:|--:|
| transformers: `generate(custom_generate=...)` | 60 | 51 | 49 (`.generate(`) | **0** |
| nltk: a Stanford tagger or parser | 11 | 5 | 0 | **0** |

So, as far as their code shows, none of these projects is exposed through those two.

lmdb is different. Its bugs are triggered by opening a crafted `data.mdb` file, and 3 of the 4
repositories open LMDB files: two load atomistic datasets in ASE's `.aselmdb` format, which
users download (OMol25 and others), and one keeps its own cache in LMDB. So their code reaches
the vulnerable function; whether the file can come from someone else depends on where the
dataset comes from, usually the publisher's own servers. The fourth does not open LMDB in its
own code. One of the four also caps `lmdb<=1.7.3` in the package it publishes, so its users
cannot get the fix at all. The other 15 (streamlit's
weak cache hash needs local access and is rated low; the langchain-core one needs untrusted
template strings; the vllm one needs crafted multichannel audio; the Tomcat one is in smoke
tests) were not profiled. The finding is not "these companies are vulnerable": it is that
their scanners cannot tell, because the advisory data is wrong, and one fix at the source
corrects every scanner at once.

**Note on the Dependabot row (December 16, 2026).** Version updates under `pip` edit
`pyproject.toml` and never `uv.lock`: dependabot-core's python package manager has no `uv.lock`
support, and every `dependabot/pip/` pull request checked in three such repositories changed
`pyproject.toml` only. Those repositories do get pull requests that change `uv.lock`, but they are
security updates (a separate repository setting, on `dependabot/uv/` branches), which only cover
packages with an alert. A correction published earlier the same day (depquiet 0.106.7) mistook
those security updates for `pip` version updates and narrowed this row to grouped updates; that
was wrong and is undone in 0.106.8.

## Requirement files

The first run read lockfiles and `requirements.txt` only. The pins in `requirements-sft.txt`,
`requirements.lock.txt` or `requirements/gpu.txt` were not read, and that gap was not limited to
`depquiet org`: pip-audit audited those files, but depquiet's own range check never saw them.
Fixed in 0.92.0, and the run repeated with it: 19 more lockfiles (18 transformers, 1
vllm) in 8 more repositories, none of the first run's 66 gone. The first run's counts were 5,141
repositories, 3,340 with a lockfile, 12,895 lockfiles, 66 findings in 50 repositories.

The run above is the third, with 0.93.1: it adds the 11 corrections for advisories that name no
fixed release, which found 6 more lockfiles (lmdb in 5, flash-attn in 1); 2 more come from a
repository that changed between runs. 0.93.1 also fixes a gap this run found: microsoft/vscode
came back "not checked" on a slow link, because its lockfiles were fetched one request each.

PyTorch is counted as a project of its own, not as Meta's: the PyTorch Foundation runs it.

## What the run found in depquiet

The first pass left 13 repositories "not checked". Every cause was a depquiet bug or gap, all
fixed in 0.91.0: pnpm lockfiles whose snapshot keys are longer than 1,024 characters (YAML
writes them as explicit keys; this affected every depquiet scan of such a project),
symlinked lockfiles, empty repositories, GitHub's raw-file rate limit on very large
repositories, and one malformed lockfile hiding the rest of its repository. The two lockfiles
that remain unreadable are invalid JSON in their own repositories (a missing comma, a stray
control character); fixes were offered to both. SAP merged the control-character fix in
[sailing-analytics #153](https://github.com/SAP/sailing-analytics/pull/153) on December 14, 2026.

## Go paths, December 15, 2026

A second run with depquiet 0.105.1, which also knows the Go advisories that name a module or
package path no lockfile holds ([module paths](../../docs/module-paths.md)) and reads Go
projects at the versions their `go.mod` requires: `depquiet org <organization> --days 90
--limit 150 --json`, root lockfiles only, over 32 large organizations (cloud, infrastructure and
AI companies).

| | |
|:--|--:|
| Organizations | 32 (16 reached the cap of 150 repositories) |
| Active repositories (pushed in the last 90 days) | 3,230 |
| Repositories with a lockfile at the root | 1,755 (1,859 lockfiles, none unreadable) |
| Advisory matches | 282, in 214 repositories of 28 organizations |
| of which Go advisories that name a package instead of its module | 267 |
| of which advisory ranges depquiet found wrong | 15 |

| Advisory | Module or package | Severity | Repositories | Organizations |
|:--|:--|:--|--:|--:|
| GHSA-rrfc-gjm9-cgrj | go.opentelemetry.io/otel (`baggage`) | moderate | 158 | 25 |
| GHSA-w4gw-w5jq-g9jh | golang.org/x/net (`html`) | moderate | 36 | 13 |
| GHSA-5wrp-cwcj-q835 | go.opentelemetry.io/otel (`baggage`) | moderate | 18 | 12 |
| GHSA-56w8-48fp-6mgv | golang.org/x/crypto (`ssh/agent`) | high | 19 | 11 |
| GHSA-w32m-9786-jp63 | golang.org/x/net (`html`) | high | 16 | 10 |
| GHSA-c97m-vxhj-p7j6 | github.com/yuin/goldmark (`renderer/html`) | moderate | 16 | 13 |
| GHSA-gx77-xgc2-4888 | ray (range) | critical | 9 | 4 |
| GHSA-rjr7-jggh-pgcp, GHSA-9g5q-2w5x-hmxf | github.com/go-chi/chi and /v5 (`middleware`) | high | 2 each | 2 |
| GHSA-x9r9-c232-4q39 | transformers (range) | high | 3 | 2 |
| GHSA-f4hp-rmr7-r7v8 | torch (range) | moderate | 2 | 2 |
| GHSA-7g5w-pq96-8c5w | flash-attn (range) | high | 1 | 1 |

Every high and critical match was then read in the repository's code. None gave grounds for
a report:

- **Go packages (30 repositories).** A depth-1 clone of each, searched for an import of the
  package the advisory names (vendored code left out): not one imports `golang.org/x/crypto/ssh/agent`,
  `golang.org/x/net/html` or chi's `middleware`. They use the module's other packages or get it
  through a dependency, which may or may not build the vulnerable package. A tool that reports the module
  would raise all 30; depquiet now says, for a project it scans locally, whether its own code
  imports the package (0.104.0). A call graph (govulncheck) would settle what reaches it; this
  study did not run one.
- **ray (9 repositories).** The advisory is that Ray's token authentication is off by default,
  which matters where a Ray dashboard or client port is reachable. Their files were searched
  for how they start Ray (`ray start`, `ray.init`, Ray Serve, dashboard settings). One deploys
  Ray clusters for its users and routes the dashboard through an authenticating proxy; the
  others use Ray in tests, on batch clusters, as a client library or to serve a model, and none
  has a setting that exposes the dashboard. Deployments themselves were not seen.
- **transformers (3 repositories).** The advisory is a file written to the Hub module cache,
  before the trust check, when a model from a Hub repository an attacker controls is loaded
  with custom generation code; the file does not run unless the user trusts remote code. None
  of the three passes `custom_generate`; which models they load was not traced.
- **flash-attn (1 repository).** It does not use flash-attn's checkpoint loading
  (`flash_attn.utils.pretrained`), where the advisory's `torch.load` is.

The moderate OpenTelemetry advisories are the widest: 158 repositories in 25 organizations
lock a release before 1.47.0. The advisory itself calls the effect bounded memory-allocation
amplification on a parsed `baggage` header, with no shown denial of service, so no repository
was told about it either.

So of 282 matches in the code of 32 large organizations, none gave grounds for a report on the
day of the run: most were a module whose vulnerable package the repository does not import.
Repositories and organizations are not named.

This section first gave 398 matches, from a run with 0.105.0: that version still counted a Go
module that `go.sum` lists and `go.mod` does not require, which is not built. 0.105.1 fixed it
and the run above replaced it; the 30 repositories with a high Go match were all among the 34
read before.

### Nested lockfiles, December 16, 2026

The run above read root lockfiles only. A third run added `--deep`, which reads every lockfile
in a repository and not just the one at the root, over 64 large organizations (the 32 above and
32 more): `depquiet org <organization> --deep --days 90 --json`.

| | |
|:--|--:|
| Organizations | 64 |
| Active repositories (pushed in the last 90 days) | 4,880 |
| Repositories with at least one lockfile | 3,239 (13,348 lockfiles, 3 unreadable) |
| Advisory matches | 1,193, in 449 repositories of 52 organizations |
| of which Go advisories that name a package instead of its module | 924, in 344 repositories |
| of which advisory ranges depquiet found wrong | 269, in 111 repositories (17 advisories) |

Reading nested lockfiles multiplies the Go package-path matches: 924 here against 267 at the
root, because a Go service's `go.mod` usually sits in a sub-folder. The widest is still the
moderate OpenTelemetry `baggage` advisory, now 252 repositories in 42 organizations. As at the
root, each names a package (`go.opentelemetry.io/otel`, `golang.org/x/net/html`, chi's
`middleware`, goldmark's `renderer/html`) that a tool matching the advisory by module path would
raise for every repository requiring the module, whether or not its code imports that package;
depquiet reports, for a project it scans locally, whether the code imports it.

The 269 range matches span 17 advisories, all of them ones the sections above and the
[range study](../range_check/README.md) already cover. Each range was checked against OSV.dev on
the day of the run and was still wrong. Every high and critical range match was read in the
repositories' code. Ray (20 repositories, the most common critical) came out as at the root:
its dashboards sit behind an authenticating proxy, or are not exposed. The lmdb, sglang and
boltz matches each need a crafted input file or a non-default flag; they were reviewed one
repository at a time, and transformers and nltk against the reachability recorded above.

Counts only; repositories and organizations are not named.

## Limits

- At most 100 repositories per organization, pushed in the last 60 days; the 60-day window and
  the cap make this a sample of active code, not an inventory.
- Requirement files are read when named `requirements*.txt` or kept in a `requirements/`
  folder; development ones (`requirements-dev.txt`, `requirements/test.txt`) are left out, and
  a requirement file counts only its exact pins. Other names (`constraints.txt`) are not read.
- The check knows the 33 advisory ranges depquiet found wrong and still open; a range nobody
  has checked can be wrong too.
- Reachability is read from code at the default branch; code built at run time, private forks
  and deployments are not seen.

Repositories are not named here: the output stays local and only counts are published. To run
it yourself on one organization: `depquiet org <organization> --deep` (set `GITHUB_TOKEN`).
The full run: [`run.py`](run.py).
