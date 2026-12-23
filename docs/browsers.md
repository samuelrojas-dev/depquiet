# Exploited bugs in the browser Playwright or Puppeteer installs

Each release of Playwright and Puppeteer asks for one version of Chromium. `pip install
playwright==1.43.0` and `playwright install` bring Chromium 124.0.6367.29, from April 2024. It never
updates by itself, and Playwright starts it with `--no-sandbox` unless you set `chromium_sandbox`. No
advisory for `playwright` lists the bugs of that Chromium, so `pip-audit` and `npm audit` say nothing.

That is fine for testing your own app. It is not for a program that opens pages someone else wrote: a
scraper, a service that makes PDFs or screenshots, an AI agent that browses. In May 2026 a researcher
[got a shell on a company's server](https://www.browserless.io/blog/playwright-vulnerability) that way,
through an old Chromium without its sandbox that Playwright started.

Every scan checks the release you lock, offline:

```text
playwright 1.43.0 (PyPI) installs Chromium 124.0.6367.29, which has 6 bugs used in real attacks, and starts it without its sandbox. No advisory for playwright says so. It matters if it opens pages you do not control. Upgrade to 1.65.0.
   CVE-2026-111497 (on CISA's list of exploited bugs since 2026-10-27): Out of bounds write in the Brotli decoder.
   CVE-2024-7971 (on CISA's list of exploited bugs since 2024-08-26): Type confusion in V8.
   ...
```

`--json` lists them under `advisory_corrections`, with `"kind": "browser"`. `depquiet org` reports them
too, and `--no-corrections` skips them.

As of 2026-12-23:

| Package | Releases checked | With at least one | First without them |
|---|---|---|---|
| `playwright` (PyPI) | 63, since 1.22.0 | 57 | 1.65.0 |
| `patchright` (PyPI) | 34 | 34 | none yet |
| `playwright-core` (npm, comes with `playwright`) | 105, since 1.22.0 | 100 | 1.65.0 |
| `patchright-core` (npm) | 45 | 42 | 1.65.2 |
| `puppeteer` (npm) | 213, since 20.0.0 | 205 | 25.17.0 |

Older releases name a build number and not a version, and are not checked.

## When it is not reported

If only your tests use the browser:

- `package-lock.json` marks it as a development dependency, or `package.json` lists it only there;
- the only files that import it are tests;
- a Python project locks `pytest-playwright`, and none of its code imports `playwright`.

When nothing in the project says, it is reported.

## How it is known

[`corrections/browsers.py`](../corrections/browsers.py) reads the version each release asks for in the
published package: `browsers.json` in Playwright's driver, `revisions.js` in `puppeteer-core`. Nothing
is installed or run.

The bugs are the 62 of [the Electron list](electron.md), all on CISA's list of vulnerabilities used in
real attacks. A Chromium counts as having one only with proof: it is older than the version Chrome
fixed it in, and not older than the oldest Chromium an Electron release needed the patch for. So the
number is a minimum. CVE-2025-2783 was fixed long after Chromium 124, but the oldest proof is for 130,
so it is not counted for 124.

## What it does not tell you

- **Whether you use that browser.** You can start another one (`channel="chrome"`,
  `executable_path`) or connect to a remote one.
- **All its bugs.** Chrome fixes dozens in each release. These are only the ones known to be used in
  attacks. For pages you do not control, use the newest release, with the sandbox on, away from
  anything valuable.

The [weekly workflow](../.github/workflows/inside-packages.yml) reads the new releases and fails when
the list changes.
