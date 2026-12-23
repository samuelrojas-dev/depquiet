# Exploited Chromium bugs in your Electron

An Electron release carries the Chromium of its day. CISA's list of vulnerabilities used in real
attacks has 74 Chromium bugs and one in Brotli, which Chromium also uses. 62 of the 75 reached
Electron 8 or later. GitHub's advisories name npm's `electron` for 3 of them, so `npm audit` says
nothing about the rest. Every scan checks the release you lock, offline:

```text
electron 28.0.0 has 8 Chromium bugs used in real attacks, and npm audit does not report them: no advisory names electron. Upgrade to 43.8.8: Electron 28 gets no more fixes.
   CVE-2024-3157 (on CISA's list of exploited bugs since 2026-12-16): Out of bounds memory access in Compositing.
   ...
```

`npm audit` does report Electron's own advisories, dozens of them for old releases. This is about
the bugs it does not.

As of 2026-12-23:

- **Every release up to 41.10.7** has CVE-2026-111497, the Brotli bug known as Node2Shell. The
  decoder reads compressed web pages. Those lines ended without the fix; 42.0.0 was the first one
  built from a Chromium that has it.
- **45.0.0 to 45.7.0, 44.x before 44.11.1 and 43.x before 43.8.8** have CVE-2026-125350.
- GHSA-j7hp-h8jx-5ppr and GHSA-qqvq-6xgj-jw8g (libwebp and libvpx, 2023) list fixes for Electron
  22, 24, 25 and 26 and leave out Electron 23, which never got one.

## How it is known

[`corrections/electron_chromium.py`](../corrections/electron_chromium.py) reads Electron's published
source for all its stable releases since 8.0.0, without building or running anything:

1. Electron keeps the fixes it backports as patches, and a patch that fixes a Chromium bug names
   its number. The CVE record links the same number.
2. A release whose Chromium is at or past the version Chrome fixed it in has the fix.
3. A line counts only with proof that it had the bug: Electron added the patch there, or the line
   runs the same Chrome milestone before and after the fix. Older lines may have it too, but
   without that proof they are left out.
4. The Brotli bug is looked for in the source of the Chromium each release was built from.

For the three bugs GitHub covers, this gives the same fixed releases as its advisories.

The upgrade it suggests is always in a line Electron still fixes. The last release of an older line
can have every fix listed for it and still lack the ones for the bugs found after it ended.

## Electron in `devDependencies`

Electron's guide installs it with `--save-dev`, and depquiet filters alerts for development
dependencies. But the packager copies that Electron into the app, so it is what your users run.
Its alerts are no longer filtered for that reason, unless only your tests use it.

The [weekly workflow](../.github/workflows/inside-packages.yml) rebuilds the list and fails when it
changes.
