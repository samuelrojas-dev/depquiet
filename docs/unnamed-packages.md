# Exploited code in a package the advisory does not name

GitHub's advisory for CVE-2022-22947, a code injection in Spring Cloud Gateway used in real attacks,
names `org.springframework.cloud:spring-cloud-gateway`. That is the project's parent POM: it holds
no code, and no build depends on it. The code is in `spring-cloud-gateway-server`. A scanner matches
names, so a project locking `spring-cloud-gateway-server` 3.1.0 gets no alert.

Every scan checks your lockfiles, or the components of an SBOM with `--from-sbom`, against 23 packages
like that one, offline:

```text
Used in real attacks, and your scanner does not report it (1): CISA lists these as exploited, but their advisories name other packages. Each was checked in the published package.
   org.springframework.cloud:spring-cloud-gateway-server 3.1.0 (Maven): GHSA-3gx9-37ww-9qw6 (critical) names org.springframework.cloud:spring-cloud-gateway, not this package, which has the vulnerable code. ... Upgrade to 3.1.1.
```

`--json` lists them under `advisory_corrections`, with `"kind": "unnamed_package"`.

As of 2026-12-23, 23 packages and 13 advisories, all on CISA's list of vulnerabilities used in real
attacks:

| Vulnerability | The advisory names | The code is also in | Releases | Fixed in |
|---|---|---|---|---|
| CVE-2022-22947 | `spring-cloud-gateway` | `spring-cloud-gateway-server` | 13, 2.2.6 to 3.1.0 | 3.0.7, 3.1.1 |
| CVE-2022-22947 | `spring-cloud-gateway` | `spring-cloud-gateway-core` | 17, 2.0.0 to 2.2.5 | none |
| CVE-2023-46604 | `activemq-client`, `activemq-openwire-legacy` | `activemq-all` | 74, 4.1.2 to 5.18.2 | 5.15.16, 5.16.7, 5.17.6, 5.18.3 |
| CVE-2023-46604 | `activemq-client`, `activemq-openwire-legacy` | `activemq-core` | 16, 4.1.1 to 5.7.0 | none |
| CVE-2022-33891 | `spark-parent_2.12` | `spark-core_2.10` | 11, 2.0.0 to 2.2.3 | none |
| CVE-2022-33891 | `spark-parent_2.12` | `spark-core_2.11` | 25, 2.0.0 to 2.4.8 | none |
| CVE-2022-33891 | `spark-parent_2.12` | `spark-core_2.12` | 19, 2.4.0 to 3.2.1 | 3.2.2 |
| CVE-2022-33891 | `spark-parent_2.12` | `spark-core_2.13` | 2, 3.2.0 to 3.2.1 | 3.2.2 |
| CVE-2020-1938 | `tomcat-embed-core` | `tomcat-coyote` | 172, 7.0.0 to 9.0.30 | 7.0.100, 8.5.51, 9.0.31 |
| CVE-2023-33246 | `rocketmq-namesrv` for these releases | `rocketmq-broker` | 21, 4.0.0-incubating to 4.9.5 | 4.9.6 |
| CVE-2018-1273 | newer releases only | `spring-data-commons` | 21, 1.10.0 to 1.12.11 | 1.13.11 |
| CVE-2016-3088 | `activemq-client` | `activemq-fileserver` | 35, 5.0.0 to 5.13.5 | none |
| CVE-2020-11023 | `jquery` | `org.webjars:jquery` | 48, 1.5.2 to 3.4.1 | 3.5.0 |
| CVE-2020-11023 | `jquery` | `org.webjars.bower:jquery` | 44, 1.4.0 to 3.4.1 | 3.5.0 |
| CVE-2026-140097 | `vite`, `vite-plus` | `rolldown-vite` | 76, 0.0.3 to 7.3.1 | none |
| CVE-2026-39987 | `marimo` | `marimo-base` | 173, 0.9.7 to 0.22.5 | 0.23.0 |
| CVE-2026-33017 | `langflow` | `langflow-base` | 32, 0.3.0 to 0.8.4 | 0.9.0 |
| CVE-2026-55255 | `langflow` | `langflow-base` | 126, 0.0.13 to 0.9.0 | 0.9.1 |
| CVE-2026-111497 | `brotli`, `brotlicffi` (PyPI) | `pyarrow` | 47, 0.14.0 to 26.0.0 | 26.0.1 |
| CVE-2026-111497 | `brotli`, `brotlicffi` (PyPI) | `pymupdf` | 11, 1.26.0 to 1.27.2.3 | 1.28.0 |
| CVE-2026-111497 | `brotli`, `brotlicffi` (PyPI) | `curl-cffi` | 45, 0.2.0 to 0.16.3 | 0.17.0 |
| CVE-2026-111497 | `brotli`, `brotlicffi` (PyPI) | `pycurl` | 7, 7.45.3 to 7.48.0 | 7.49.0 |
| CVE-2026-111497 | `brotli`, `brotlicffi` (PyPI) | `brotli` (RubyGems) | 9, 0.2.1 to 0.9.0 | 0.9.1 |
| CVE-2026-111497 | `brotli`, `brotlicffi` (PyPI) | `brotli4j` (Maven) | 30, 1.0.0 to 1.23.0 | 1.24.0 |

These are not new vulnerabilities, and most of the releases are old. What is new is that a scanner
says nothing about them.

## Copies of the Brotli decoder

CVE-2026-111497, also called Node2Shell, is a bug in Google's Brotli decoder. GitHub's advisory names
PyPI's `brotli` and `brotlicffi`, but other packages compile the same C code into their own files, and
updating `brotli` does not change those. That was public soon after the bug: [Arrow's release
notes](https://arrow.apache.org/blog/2026/11/03/26.0.1-release/) say that its wheels were affected,
and security companies published lists of copies. The advisory still does not name them.

The version number of a copy is not enough. PyMuPDF 1.28.0 to 2.0 say Brotli 1.2.0, an affected
release, but MuPDF had already taken the fix from Brotli's repository. So the files are read: the fix
added an error, `BLOCK_SWITCH`, and in these packages the compiled decoder keeps the names of its
errors. A release is listed when the other names are there and this one is not.

- For PyPI, the x86_64 Linux wheel of each release is read. A wheel for another system can differ:
  `curl-cffi` 0.7.4 for macOS has no Brotli.
- The gem uses the system's Brotli when it finds one while it is installed. Then that is the copy to
  update.
- A package with no fixed release yet, such as Pillow 13.0.0, is not listed. Pillow uses Brotli only to
  open WOFF2 fonts.
- The Node.js inside `node`, `playwright` and others is [checked apart](node-runtime.md).

The attacks CISA lists are on the bug, not on each of these packages. For `pyarrow`, what has been
shown is a small input that never finishes.

## How the list is built

CISA's list was crossed with GitHub's reviewed advisories: 155 of them are about a vulnerability on
it. For each one, the package its fix landed in was compared with the ones the advisory names, and
every difference was read by hand. Many were not gaps and were left out: the package brings a named
one as a dependency (`shiro-all`, `activemq-osgi`), another advisory covers it (`next`,
`@vitejs/plugin-rsc`), or its maintainers say it is not affected (the React Native CLI before 18).

[`corrections/unnamed_packages.py`](../corrections/unnamed_packages.py) then checks every release in
the package its registry serves, without running it:

1. It has the file with the vulnerable code, and not the fix
   ([the patterns](../corrections/unnamed_packages.json)). `activemq-all` 5.18.2 holds the same
   `BaseDataStreamMarshaller` classes as `activemq-client`, and 5.18.3 is the first with the check that
   fixes them. A release without the file is not counted either way: the file may have moved.
2. Neither the advisory nor another record with the same CVE on OSV.dev covers it.

The [weekly workflow](../.github/workflows/inside-packages.yml) checks both again: when GitHub names
one of these packages, it leaves the list.

Having the code does not mean it can be reached. CVE-2020-1938 needs an AJP connector open to the
attacker, and CVE-2022-33891 needs Spark's access lists turned on. Read the advisory.
