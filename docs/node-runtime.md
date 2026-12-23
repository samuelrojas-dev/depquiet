# The Node.js inside your packages

`npm install node@22.10.0` installs Node.js 22.10.0. Node.js itself lists 72 vulnerabilities for
that release (4 of them only on some systems), and one, CVE-2026-111497 ("Node2Shell"), is used in
real attacks. `npm audit` answers "found 0 vulnerabilities".

The usual explanation is that `npm audit` cannot see Node.js, because Node.js is not in the
lockfile. When you install it as a package, it is. Node.js publishes its vulnerabilities as data;
every scan crosses that data with your lockfiles, offline:

```text
The Node.js inside a package you lock (2): npm audit and pip-audit do not report its vulnerabilities, which Node.js publishes in a list of its own.
   node 22.10.0 (npm) carries Node.js 22.10.0: 72 known vulnerabilities (24 high, 33 moderate, 15 low), 1 used in real attacks. Upgrade to 22.24.0.
      CVE-2026-111497 (high, used in real attacks): Node.js Brotli decoder out-of-bounds write permits remote code execution.
      ...
   playwright 1.64.0 (PyPI) carries Node.js 24.21.0: its code reaches this vulnerability. Playwright decompresses web answers with it (page.request, route.fetch). Upgrade to 1.64.1.
      CVE-2026-111497 (high, used in real attacks): Node.js Brotli decoder out-of-bounds write permits remote code execution.
```

`--json` lists every one under `advisory_corrections`, with `"kind": "node_runtime"`, the
`program` and, in `exploited`, the day CISA added it to its list of exploited vulnerabilities.
`depquiet org` reports them too, `--from-sbom` checks the components of an SBOM, and
`--no-corrections` skips all of it.

## Which packages

As of 2026-12-23:

| Package | Releases with a known vulnerability | First without one |
|---|---|---|
| `node` (npm) | 678 of 686 | 22.24.0, 24.24.0, 26.15.1 |
| `node-linux-x64` and the 9 others `node` takes the executable from (npm) | 4,880 of 4,946 | the same |
| `nodejs-wheel-binaries` (PyPI) | 56 of 56 | none published |
| `nodejs-wheel` (PyPI) | 11 of 11 | none published |
| `nodejs-bin` (PyPI) | 10 of 10 | none published |
| `comfy-agent-node` (PyPI) | 3 of 3 | none published |
| `playwright` (PyPI) | 86 of 93 | 1.64.1 |
| `patchright` (PyPI) | 31 of 34 | 1.64.2 |
| `rebrowser-playwright` (PyPI) | 9 of 10 | 1.64.102 |

The Node.js that pnpm downloads itself (`node@runtime:22.10.0` in `pnpm-lock.yaml`) is checked
too. So is its Deno, against the [Deno advisories](bundled-programs.md).

- npm counted about 1,030,000 downloads of `node` in the week before December 23, 2026.
- `nodejs-wheel-binaries` had 31.6 million downloads in the 30 days before December 1, 2026
  ([top-pypi-packages](https://github.com/hugovk/top-pypi-packages)). Its newest stable release is
  24.19.0, from August, and the first Node.js 24 without the exploited bug is 24.22.1. The maintainer
  built that one, but
  [the project had used up its space on PyPI](https://github.com/njzjz/nodejs-wheel/issues/234).
  `basedpyright`, with 21 million downloads in those days, depends on it to run its type checker,
  which reads local files: the bug needs Brotli data from someone else.
- Playwright published a fixed release one day after Node.js did.

`npm audit` was asked about all 5,558 npm releases with one, and PyPI's vulnerability data, which pip-audit
reads, about the 206 of PyPI. The only answer was GitHub's one advisory that names npm's `node`:
CVE-2026-143945, critical, in Node.js 26 before 26.15.1, published on December 17, 2026. `npm audit`
reports it for `node`, so depquiet does not repeat it there; it does for the other packages.

## How the list is built

[`corrections/node_runtime.py`](../corrections/node_runtime.py) takes the 235 vulnerabilities Node.js
has published, one file each, from
[nodejs/security-wg](https://github.com/nodejs/security-wg/tree/main/vuln/core), and that advisory.
Its `index.json` is not used: on December 23, 2026 it lacked the 32 published since November. Then:

1. For npm, a release counts when `node-linux-x64` has the same one. That leaves out 169 older
   releases of `node`, which were packaged in another way.
2. For PyPI, the executable inside the Linux wheel is read, not run, for its version. The number of
   the package is not enough: `nodejs-wheel-binaries` 24.17.0 carries Node.js 24.19.0.
3. An entry only covers the release lines that had support when it was written. For CVE-2026-111497
   the older lines were added after looking for the bug in the source of each release: every
   Node.js with Brotli has it, from 10.16.0 on.
4. For `playwright` and its variants only CVE-2026-111497 is listed, because their code does reach
   it: the driver decompresses the answers of `page.request` and `route.fetch` with that Node.js.

The bug was then looked for in the published executables themselves, without running them. The fix
adds an error text to the decoder, `ERROR_FORMAT_BLOCK_SWITCH`. It is missing from the 25 releases
read before the fix (among them 22.23.3, 24.22.0 and 26.12.0 on Linux, `playwright` 1.64.0 and
`nodejs-wheel-binaries` 24.19.0) and present in the 8 read after it (22.23.4, 24.22.1, 26.12.1,
26.15.1 and `playwright` 1.64.1 among them), on Linux, Windows and macOS.

The packages were looked for in the 15,000 most downloaded projects of PyPI, by listing what their
newest Linux wheel holds. `cursor-sdk` carries a Node.js too, with a version that has the fix.

Dependabot was not tested. GitHub says that
[only the advisories it has reviewed](https://docs.github.com/en/code-security/dependabot/dependabot-alerts/about-dependabot-alerts)
cause alerts, and the one above is the only reviewed one that names any of these packages.

## What it does not tell you

- **Whether you use the part that is broken.** Most of these are about HTTP/2 servers, TLS or the
  permission model. A Node.js that only runs a type checker does not reach them.
- **Everything about an old line.** Nobody writes entries for Node.js 20 or older anymore, so few
  known vulnerabilities there does not mean few vulnerabilities. depquiet never suggests moving to
  a line without support.
- **The Node.js you do not lock**: the one in your image, in `.nvmrc` or in `setup-node`. For
  containers, use a scanner that reads images.

The [weekly workflow](../.github/workflows/inside-packages.yml) rebuilds the list and fails when it
changes.
