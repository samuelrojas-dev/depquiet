# Go advisories that name the wrong module path

A Go module at major version 2 or above has its own path. Release 2.0.3 of
`github.com/foo/bar` is published as `github.com/foo/bar/v2`; the path `github.com/foo/bar` never
has a 2.0.3 (unless the repository has no `go.mod`, the `+incompatible` case). Go tools match an
advisory to a lockfile by that exact path.

So an advisory that names `github.com/foo/bar` with "fixed in 2.0.3" reaches nobody. No lockfile
holds `github.com/foo/bar` at a 2.x release, and the projects that lock `github.com/foo/bar/v2`
below 2.0.3 are reported clean by every tool that reads the advisory. GitHub fixes these when
someone sends a correction (it merged one for cosign's `/v2` and `/v3` paths in November 2026),
but many are still there.

A second kind is the same miss from the other side: an advisory that names a package inside a
module (`golang.org/x/net/html`, `github.com/go-chi/chi/v5/middleware`) instead of the module
(`golang.org/x/net`, `github.com/go-chi/chi/v5`). A `go.mod` and `go.sum` hold modules, and OSV
defines a Go package name as the module path, so tools that match by module never meet the
package name. Trivy's maintainers said so about chi's middleware advisory
([aquasecurity/trivy#11018](https://github.com/aquasecurity/trivy/discussions/11018)), and GitHub
merged such a correction for another chi advisory in November 2026 (#8995). Whether Dependabot
matches a package path is not documented, so for this kind depquiet names tools that match by
module, not Dependabot.

Every `depquiet` scan checks your Go lockfiles against a list of them, offline, along with the
[advisory corrections](../corrections/README.md); `--no-corrections` skips both. A release
appears only when the advisory's own range covers it under the path it is published under:

```
Go advisories that name the wrong module path for a release you lock (1): GitHub's advisory gives the range under a path this release is not published under (a missing /vN), or under a package instead of its module, so tools that match the module path report it clean.
   github.com/git-lfs/git-lfs/v3 3.7.0: GHSA-6pvw-g552-53c5 (high) names github.com/git-lfs/git-lfs, but this major is published only as github.com/git-lfs/git-lfs/v3, so the advisory matches no lockfile. Its range covers this release. Upgrade to 3.7.1. The Go vulnerability database names github.com/git-lfs/git-lfs/v3 (GO-2025-4038), so govulncheck and OSV.dev report it; tools that read GitHub's advisory, such as Dependabot, do not.
```

A package path also says where the vulnerable code is. For those, a scan reads the `import`
lines of the project's `.go` files (comments ignored) and adds "Your code imports
golang.org/x/net/html." or "No .go file here imports golang.org/x/net/html; a dependency still
may." The finding stays either way: a dependency can import the package, and only a call graph
(govulncheck) shows whether its code runs. `--json` carries it as `"imported": "yes"` or `"no"`;
it is empty when there is no Go source to read, or when part of it could not be read.

They are counted by `--fail-on-findings`, listed under `advisory_corrections` in `--json` (with
`"kind": "module_path"` or `"package_path"`, and the `named` path), and reported by `depquiet org`.

## How the list is built

[`corrections/module_paths.py`](../corrections/module_paths.py) reads every GitHub-reviewed Go
advisory and keeps a package entry when all of these hold:

1. It names a path with no `/vN` suffix, and a bound of one of its ranges is a release of major
   N >= 2. Pseudo-versions are left out: they are real versions of the path they name.
2. The Go module proxy has no release of that major on the named path, `+incompatible` included.
3. The proxy serves `PATH/vN` releases inside the range (as GitHub reads it, with the
   `last_known_affected_version_range` bound Dependabot also uses), and the `go.mod` of the
   newest one the proxy can serve declares `module PATH/vN`. A repository can tag 2.x releases
   before its `go.mod` moves to `/v2`, and those are not installable under either path:
   OpenBao's 2.0 to 2.6 are published only as pseudo-versions of the bare path, which is what
   its advisories name, so they are right and left out. A `go.mod` that declares another path
   is left out too: `github.com/lxc/lxd` now serves Incus, a fork, not the LXD its advisory is
   about. So are releases the proxy lists but cannot serve (antrea.io/antrea/v2 before 2.5.2).
4. Neither the advisory nor another one with a shared alias (a CVE) names that module. Dragonfly's
   advisories name `github.com/dragonflyoss/dragonfly` with fixes in 2.x, but they also name
   `d7y.io/dragonfly/v2`, the path its 2.x releases declare, so they are left out.
5. [`module_paths_checked.json`](../corrections/module_paths_checked.json) does not record it as
   read by hand and right as it is (golang-fips/openssl's GHSA-3h3x-2hwv-hr52, where the
   repository's owner removed the v2 module).

For each entry it also records the Go vulnerability database ids that name the module (through
OSV.dev), so the message can say which tools already report it.

For the second kind, an entry is kept when the path it names is no module at all (the proxy has
no release list for it and no `@latest`, so a module nested in its repository without tags of
its own, such as `github.com/mattermost/mattermost/server/v8`, is left alone), the longest prefix
of it that is a module has releases inside the range, the `go.mod` of the newest one that loads
declares that module, and nothing with a shared alias names the module. A name that ends in a
major-version segment the proxy does not know (`github.com/zitadel/zitadel/v2`) is not read as a
package: like OpenBao's, those tags were never published under that path.

The list is rebuilt every week by the [module paths workflow](../.github/workflows/module-paths.yml),
which fails when an advisory joins or leaves it.

## What it found (December 15, 2026)

32 advisories, on 23 modules: argo-cd, nats-server, git-lfs, centrifugo, kube-router, kuma,
telepresence, gofiber, cosign, imgproxy, OpenList, sftpgo, gotify and others. For 28 the Go
vulnerability database names the right module, so govulncheck and OSV.dev report the releases
and GitHub's advisory, which Dependabot reads, does not. For 4, no database names it:
github.com/mattermost/mattermost-server/v6, github.com/heroiclabs/nakama/v3,
github.com/bits-and-blooms/bloom/v3 and github.com/traefik/traefik/v3.

The first list (0.102.0) had two entries it should not have: an LXD advisory read as one about
Incus, because the builder followed the path a `go.mod` declares, and antrea releases past
2.5.1, because it ignored GitHub's `< 2.5.2` bound. 0.102.1 fixed both.

Package paths: 17 advisories, among them golang.org/x/net (`html`, two), golang.org/x/crypto
(`ssh/agent`), go.opentelemetry.io/otel (`baggage` and `propagation`, two), github.com/go-chi/chi
from v1 to v5 (`middleware`, two), github.com/yuin/goldmark, github.com/caddyserver/caddy/v2,
github.com/argoproj/argo-cd/v2, the Incus client and k8s.io/kubernetes (`pkg/kubelet`). For chi
before v5 and for u-root the Go vulnerability database does not name the module either.

On December 23 there were 30 of the first kind, on 21 modules, and 19 package paths, on 17. The six
new ones are in golang.org/x: image (`webp`, `bmp` and `tiff`), net (`html`), text (`secure/precis`)
and sys (`windows`).

A command is left out: an advisory that names `.../cmd/incusd` or `k8s.io/kubernetes/cmd/kubelet`
is about a program, a `package main` nothing can import, so no project that locks the module
has its code. Naming the module would alert every user of its library packages (an Incus client)
for a daemon's flaw. 0.103.0 listed 23 such advisories (Incus' daemon, kubelet, kube-apiserver
and pinchtab); 0.104.1 took them out.

Some already have a correction waiting at GitHub from someone else (centrifugo, gofiber, kuma,
telepresence, kube-router, cosign and gobgp, December 2026). When GitHub merges one, the next
build of the list drops it.

## Corrections sent to GitHub

Each adds the major-version module with the advisory's own range, checked against the proxy and,
where the advisory names no fixed release, the fix commit's first tag. GitHub has applied six of
them so far (#12740 by editing the advisory directly, the
others by merging):

| Advisory | Module added | Pull request |
|:--|:--|:--|
| GHSA-vpjc-4jcv-jc29 (critical) | github.com/nats-io/nats-server/v2 | [#12709](https://github.com/github/advisory-database/pull/12709) |
| GHSA-6pvw-g552-53c5 (high) | github.com/git-lfs/git-lfs/v3 | [#12710](https://github.com/github/advisory-database/pull/12710); applied by GitHub on 2026-12-18 |
| GHSA-fgwp-pwqq-g3w4 (high) | github.com/bits-and-blooms/bloom/v3 | [#12711](https://github.com/github/advisory-database/pull/12711) |
| GHSA-xv59-gc3r-rf92 (high) | github.com/heroiclabs/nakama/v3, fixed in 3.13.0 (the fix commit, ce8d392, is not in 3.12.0) | [#12712](https://github.com/github/advisory-database/pull/12712) |
| GHSA-j2hp-6m75-v4j4 (moderate) | github.com/imgproxy/imgproxy/v3 | [#12720](https://github.com/github/advisory-database/pull/12720) |
| GHSA-h6cj-26g5-67fv (moderate) | github.com/OpenListTeam/OpenList/v4 | [#12721](https://github.com/github/advisory-database/pull/12721), approved by an OpenList maintainer; applied by GitHub on 2026-12-18 |
| GHSA-8c8w-f7wp-2jr2 (moderate) | github.com/schollz/croc/v9 | [#12722](https://github.com/github/advisory-database/pull/12722) |
| GHSA-cf7g-cm7q-rq7f (moderate) | github.com/drakkan/sftpgo/v2 | [#12723](https://github.com/github/advisory-database/pull/12723) |
| GHSA-3244-8mff-w398 (moderate) | github.com/gotify/server/v2 | [#12726](https://github.com/github/advisory-database/pull/12726) |
| GHSA-xv6x-456v-24xh (moderate) | github.com/gotify/server/v2 | [#12727](https://github.com/github/advisory-database/pull/12727) |
| GHSA-mv7x-27pc-8c96 (moderate) | github.com/pydio/cells/v4 | [#12728](https://github.com/github/advisory-database/pull/12728) |
| GHSA-wmfc-g86p-fjvr (moderate) | github.com/pydio/cells/v4 | [#12729](https://github.com/github/advisory-database/pull/12729) |
| GHSA-w32m-9786-jp63 (high) | golang.org/x/net, for the package golang.org/x/net/html | [#12731](https://github.com/github/advisory-database/pull/12731) |
| GHSA-w4gw-w5jq-g9jh (moderate) | golang.org/x/net, for the package golang.org/x/net/html | [#12732](https://github.com/github/advisory-database/pull/12732) |
| GHSA-56w8-48fp-6mgv (high) | golang.org/x/crypto, for the package golang.org/x/crypto/ssh/agent | [#12733](https://github.com/github/advisory-database/pull/12733) |
| GHSA-c97m-vxhj-p7j6 (moderate) | github.com/yuin/goldmark, for the package .../renderer/html | [#12734](https://github.com/github/advisory-database/pull/12734) |
| GHSA-rjr7-jggh-pgcp (high) | github.com/go-chi/chi, /v2, /v3, /v4 and /v5, for their middleware packages | [#12736](https://github.com/github/advisory-database/pull/12736); applied by GitHub on 2026-12-17 |
| GHSA-9g5q-2w5x-hmxf (high) | github.com/go-chi/chi, /v2, /v3, /v4 and /v5, for their middleware packages | [#12737](https://github.com/github/advisory-database/pull/12737) |
| GHSA-p8mm-23gg-jc9r (high) | github.com/lxc/incus/v6, for the package .../client | [#12738](https://github.com/github/advisory-database/pull/12738) |
| GHSA-m2w3-8f23-hxxf (moderate) | github.com/caddyserver/caddy/v2, for the package .../modules/caddyhttp | [#12739](https://github.com/github/advisory-database/pull/12739) |
| GHSA-hcm4-6hpj-vghm (high) | github.com/zarf-dev/zarf, for the package .../src/pkg/archive | [#12740](https://github.com/github/advisory-database/pull/12740), approved by a Zarf maintainer; applied by GitHub on 2026-12-17 |
| GHSA-h34r-jxqm-qgpr (moderate) | github.com/juju/utils/v4, for the package .../cert | [#12741](https://github.com/github/advisory-database/pull/12741), approved by a Juju maintainer; applied by GitHub on 2026-12-17 |
| GHSA-2f5v-8r3f-8pww (critical) | github.com/argoproj/argo-cd/v2, three ranges | [#12742](https://github.com/github/advisory-database/pull/12742) |
| GHSA-3jfq-742w-xg8j (critical) | github.com/argoproj/argo-cd/v2, four ranges | [#12743](https://github.com/github/advisory-database/pull/12743) |
| GHSA-q9hr-j4rf-8fjc (critical) | github.com/argoproj/argo-cd/v2, four ranges | [#12744](https://github.com/github/advisory-database/pull/12744) |
| GHSA-7943-82jg-wmw5 (high) | github.com/argoproj/argo-cd/v2, three ranges | [#12745](https://github.com/github/advisory-database/pull/12745) |
| GHSA-r9cr-hvjj-496v (high) | github.com/argoproj/argo-cd/v2, three ranges | [#12746](https://github.com/github/advisory-database/pull/12746) |
| GHSA-3cqf-953p-h5cp (moderate) | github.com/argoproj/argo-cd/v2, three ranges | [#12747](https://github.com/github/advisory-database/pull/12747) |
| GHSA-h6h5-6fmq-rh28 (moderate) | github.com/argoproj/argo-cd/v2, three ranges | [#12748](https://github.com/github/advisory-database/pull/12748) |
| GHSA-pmjg-52h9-72qv (low) | github.com/argoproj/argo-cd/v2, two ranges | [#12749](https://github.com/github/advisory-database/pull/12749) |
| GHSA-87p9-x75h-p4j2 (moderate) | github.com/argoproj/argo-cd/v2, for the package .../server, three ranges | [#12750](https://github.com/github/advisory-database/pull/12750); applied by GitHub on 2026-12-17 |
| GHSA-55qj-gj3x-jq9r (moderate) | k8s.io/kubernetes, for the package .../pkg/kubelet, three ranges | [#12751](https://github.com/github/advisory-database/pull/12751) |
| GHSA-4qg8-fj49-pxjh (high) | github.com/sigstore/timestamp-authority/v2 | [#12752](https://github.com/github/advisory-database/pull/12752) |
| GHSA-5jgq-x857-p8xw (high) | github.com/tharsis/evmos/v2 | [#12753](https://github.com/github/advisory-database/pull/12753) |
| GHSA-gwpf-95jc-63rv (moderate) | github.com/mattermost/mattermost-server/v6, four ranges | [#12754](https://github.com/github/advisory-database/pull/12754) |

The form rejects a CVSS v4 vector with the `E:P` threat metric, so the chi and Caddy corrections drop
only that metric; the base metrics and the High severity are unchanged, and the comment says so.

A scan names the pull request beside the release it reports. They are listed in
[`module_paths_sent.json`](../corrections/module_paths_sent.json).

## Limits

- Only bounds of major 2 or above are read. A range "from 0 to fixed 6.9.0" is checked against
  the `/v6` module only, not `/v3` to `/v5`, though the advisory may mean those too.
- The proxy sometimes answers "temporarily unavailable" for good. The builder retries, reads a
  release list that keeps failing as absent, and stops on any other failure rather than ship a
  list with holes.
- The list ships with depquiet; the weekly workflow says when it is out of date, and a release
  carries the rebuilt list. An advisory published or corrected since the last release is not in
  it.
