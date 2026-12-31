# depquiet

<!-- mcp-name: io.github.samuelrojas-dev/depquiet -->

[![CI](https://github.com/samuelrojas-dev/depquiet/actions/workflows/ci.yml/badge.svg)](https://github.com/samuelrojas-dev/depquiet/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/depquiet)](https://pypi.org/project/depquiet/)
[![Python versions](https://img.shields.io/pypi/pyversions/depquiet)](https://pypi.org/project/depquiet/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/samuelrojas-dev/depquiet/blob/main/LICENSE)
[![codecov](https://codecov.io/gh/samuelrojas-dev/depquiet/graph/badge.svg)](https://codecov.io/gh/samuelrojas-dev/depquiet)
[![samuelrojas-dev/depquiet MCP server](https://glama.ai/mcp/servers/samuelrojas-dev/depquiet/badges/score.svg)](https://glama.ai/mcp/servers/samuelrojas-dev/depquiet)

**Dependabot says it can't update. depquiet tells you what to change, and checks it with
your project's own resolver.**

When the fix for a vulnerable dependency does not install, Dependabot reports that it
cannot update the dependency to a non-vulnerable version, and the alert stays open. Often,
one line is in the way: your own pin, a parent package that caps the vulnerable one, or a
`requires-python` that still allows an old Python. depquiet tries the change on a
temporary copy of your project with **uv**, **Poetry** or **npm** and gives you the diff
that lets the fixes install together. Your project is not touched until you apply it.

## A real case: Microsoft, in four days

On 25 December 2026 I opened [an issue](https://github.com/microsoft/prompty/issues/627) in Microsoft's Prompty: when a prompt
named no model, Prompty chose one that OpenAI had switched off, or that goes on 14 January. On 29 December they merged
[the change](https://github.com/microsoft/prompty/pull/643) that closes it: Prompty chooses no model for you any more. No known
vulnerability is involved, so an audit of your dependencies says nothing about it.

`uvx depquiet models` looks for this in your files and in the packages you installed. And `uvx depquiet names` looks for a name
that your files ask for and nobody has yet:

```text
Your files tell people to install names that PyPI does not have:
  zorbly-agent-tools  README.md:6
      Nobody has that name on PyPI.
  zorbly-search-mcp  .mcp.json:1
      Nobody has that name on PyPI.
```

## Start here

Go to the folder of your project and run one of these. You do not have to install anything first: `uvx` comes with
[uv](https://docs.astral.sh/uv/), and `pipx run` works too. None of them changes your project.

| You want to know | Run |
|---|---|
| What to change so that your dependency alerts close | `uvx --with pip-audit depquiet --fix-plan` |
| Which alerts matter, and which are only of your development tools | `uvx --with pip-audit depquiet` |
| Whether there is malware in your lockfile, or was at any time | `uvx depquiet history` |
| Whether your files ask for a package name, a GitHub account or a domain that anybody can take or that somebody took after you, or for a range that brings malware today | `uvx depquiet names` |
| Who has the names of your npm packages without the scope | `uvx depquiet names --scope @acme` |
| Whether your list of plugins has GitHub accounts that anybody can take, or that somebody took | `uvx depquiet names --catalog plugins.json` |
| How to write the new address of the repositories that moved, in your files or in your list | `uvx depquiet names --fix` |
| Whether the code of your packages takes something from a GitHub account that is not there | `uvx depquiet names --installed` |
| Which AI models you use that will be switched off | `uvx depquiet models` |
| Which online services your code calls that shut down, such as Google's Perspective API | `uvx depquiet services` |

It reads projects of npm, pnpm, Yarn, Bun, uv, Poetry and pip, and lockfiles of Go, Rust, PHP, Ruby, Dart, .NET and Gradle
([all of them](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/inputs.md)).
To have it every week, with a pull request that fixes what it can: `uvx depquiet init --github`.
What it finds that other scanners do not is [further down](#what-other-scanners-miss).

## Is there malware in your lockfile? Was there ever?

On 22 December 2026 attackers published
`pymilvus` 3.0.6. On a computer that has it installed, `pip-audit` answers "No known vulnerabilities
found", exit code 0. It is the same for all 104 malicious releases that PyPI removed from 61 projects
that are alive: pip-audit asks PyPI, and PyPI no longer has them. `npm audit` has no malware advisory
for 300 releases that are gone from npm, among them `posthog-js` 1.297.3 and `@nx/devkit` 21.5.0.
depquiet looks up every release you lock, never filters malware, and reads your whole git history for
it ([how, and the numbers](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/malware.md)).
Until 0.116.0 depquiet missed them too.

```bash
uvx depquiet history
```

## Does your project ask for a name that nobody has?

On PyPI or npm, whoever registers that name decides what you, or the people
who follow your README, install next. Nothing warns you: when the newest release of a package asks for such a name, pip and uv
go back to an older one, without saying why, npm leaves out an optional part that is not there, and `npx` and `uvx` run
whatever has the name that day. depquiet reads your requirements, what your dependencies ask for, the install commands in your
files, the instructions for your coding agents and the MCP servers of your configurations. It also finds the names that somebody
else has already (with an almost empty package, or with one that came to PyPI or npm after your files asked for it), and the ones
that npm took away because they were malware while your guide still says to install them, with the days when it did. And your own
new packages: their code is public before the first release, and until then anybody can take the name. It does the same with the
domains: the ones that you take code from, or that your program asks, and that nobody renewed or that have a typo
([how](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/names.md)).

**A real case.** The guide of [commitlint](https://github.com/conventional-changelog/commitlint) told people to install two
packages that the project does not publish, and somebody else had taken both names on npm in November 2026. I wrote to its
maintainers in private, and they [corrected the guide](https://github.com/conventional-changelog/commitlint/pull/5250) and
[added a security policy](https://github.com/conventional-changelog/commitlint/pull/5251) within a day.

```bash
uvx depquiet names
uvx depquiet names --scope @acme  # you publish npm packages: who has their names without the scope?
```

## Which AI models do you ask for, and until when do they work?

[Paste your `requirements.txt` in this page](https://samuelrojas-dev.github.io/depquiet/) to see it now,
without installing anything.

[<img src="https://raw.githubusercontent.com/samuelrojas-dev/depquiet/main/site/card.png" width="480" alt="A yellow label that says: Check the date on your packages. Best before 14 Jan 2027.">](https://samuelrojas-dev.github.io/depquiet/)

On 14 January 2027 OpenAI switches off `gpt-4o`, `gpt-4o-mini`, `gpt-4.1` and `gpt-4.1-mini`. Your code can ask
for one that is gone without naming it, because the packages you installed choose a model when you do not: `ChatOpenAI()` of
langchain-openai 1.8.11 asks for `gpt-3.5-turbo`, off since 23 October. Of the 15,000 most downloaded Python
packages, 128 have a default that is off or goes in January
([the study](https://github.com/samuelrojas-dev/depquiet/blob/main/research/2026-12-default-models/README.md)).
depquiet reads your files and those packages, and runs nothing
([how](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/models.md)).

```bash
uvx depquiet models
uvx depquiet rehearse --day 2027-01-14 -- python my_app.py
```

The second one runs your program as if it were that day
([how](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/models.md#what-will-my-program-do-that-day)).
If it has a guard, a second model that looks for attacks, see whether it still stops one: of 20 guards, 6 let it
through when their model is gone, among them OpenAI's for Python
([the study](https://github.com/samuelrojas-dev/depquiet/blob/main/research/2026-12-ai-guards/README.md)).

## Does your code call a service that shuts down?

Google's Perspective API, which many sites ask whether a comment is an insult, answers until 31 December 2026. Its
Custom Search JSON API ends the day after, and Firebase Dynamic Links on 11 January. OpenAI closed five of its APIs between
August and December 2026: Assistants, Videos, Evals, the prompts kept there and fine-tuning. A lockfile does not say it, and no
advisory does. depquiet looks for them in your
files and in the packages you installed ([how, and which ones it knows](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/services.md)).

```bash
uvx depquiet services
```

## The fix for your alerts

In a Python project you trust, open the directory containing `uv.lock` and preview the fix plan.

```bash
uvx --with pip-audit depquiet --fix-plan
```

The preview leaves your project files alone. A completed scan exits with code `1` when it finds an actionable alert.
Add `--fix-evidence` to see, under each Python alert, whether your imports even load the
code the advisory's fix changed ([how](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/fix-evidence.md)).

[Would you apply the change it suggested?](https://github.com/samuelrojas-dev/depquiet/issues/new?template=fix_plan_feedback.yml)

I used depquiet to prepare four dependency updates for MoneyPrinterTurbo. The maintainer
installed the updated dependencies from scratch, made a video with a clip and a soundtrack,
and confirmed the audit was clear. [Read his test](https://github.com/harry0703/MoneyPrinterTurbo/pull/1859#issuecomment-7270562276).

Already running `uv audit`? It tells you what is vulnerable; depquiet takes its report and
works out how to fix it, checked with uv:

```bash
uv audit --frozen --output-format json | depquiet --stdin --fix-plan
```

In a uv project without pip-audit installed, plain `depquiet` audits `uv.lock` with `uv audit`
on its own. If OSV.dev is blocked too (a company proxy that allows package registries only),
depquiet looks the locked versions up in PyPI's advisory data, the same data pip-audit reads,
and says so at the top of the report.

Or let the GitHub Action open the pull request for you, every week (the
[workflow](#the-pull-request-dependabot-would-not-open) is below).

The maintainers of 13 projects have merged a change that I found or checked with depquiet. The
[table below](#merged-upstream) also records what broke after the Wagtail merge.

What holds fixes back in practice: in the 120 most-starred GitHub projects that use uv, the
project's own `requires-python` holds back 991 security advisories, 4.4 times more than every
other package combined. [The study](https://github.com/samuelrojas-dev/depquiet/tree/main/research/2026-11-blocker-index) has the method, the data
and the scripts to reproduce it.

## Before and after

A project pins `requests==2.31.0` and `botocore==1.29.0`, and botocore holds urllib3 back.
Dependabot cannot raise a parent to fix a vulnerable transitive dependency in Python
projects ([dependabot-core#16337](https://github.com/dependabot/dependabot-core/issues/16337),
open as of November 2026), so the urllib3 alerts stay open. Real run of `--fix-plan`:

```
🔧 Fix plan
   ✓ requests 2.31.0 → 2.33.0: widen your requirement
   ✓ urllib3 1.26.20 → 2.8.0: also move botocore → 1.44.2, which holds it back  (major version change)

   Verified with uv's resolver: all fixes resolve together.
   Then run: uv lock --upgrade-package requests==2.33.0 --upgrade-package urllib3==2.8.0 --upgrade-package botocore==1.44.2
```
```diff
-    "requests==2.31.0",
-    "botocore==1.29.0",
+    "requests==2.33.0",
+    "botocore==1.44.2",
```

**10 alerts before, 0 after.** The project and the pull requests depquiet's GitHub Action
opened for it, one with uv and one with Poetry, are public:
[depquiet-fixpr-test](https://github.com/samuelrojas-dev/depquiet-fixpr-test).

depquiet verifies resolution only: whether your code works with the new versions, a major
version change above all, is for your tests to say.

## The pull request Dependabot would not open

Public test repo, November 2026: [depquiet-floor-test](https://github.com/samuelrojas-dev/depquiet-floor-test),
`requires-python = ">=3.10"` and `[tool.uv] environments = ["python_full_version >= '3.11.5'"]`.
The fixed pillow and soupsieve releases need Python 3.11 and 3.11.5. Dependabot picks its
Python from `requires-python`, not from `environments`, so it filters those releases out.

| | Dependabot | depquiet's `fix-pr` Action |
|---|---|---|
| pillow | [12.2.0 → 12.3.0](https://github.com/samuelrojas-dev/depquiet-floor-test/pull/1), still 42 advisories (pip-audit) | 12.2.0 → **13.0.0** |
| soupsieve | no pull request | 2.8.3 → **4.0.0** |
| Files changed | | `uv.lock` only, `requires-python` still `>=3.10` |
| Open Dependabot alerts | 64 | **0** after [the merge](https://github.com/samuelrojas-dev/depquiet-floor-test/pull/2) |

```yaml
# .github/workflows/depquiet-fix.yml
name: depquiet fix PR
on:
  schedule:
    - cron: "17 6 * * 1"   # Mondays
  workflow_dispatch:
permissions:
  contents: write
  pull-requests: write
jobs:
  fix:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: samuelrojas-dev/depquiet@v0
        with:
          fix-pr: "true"
          fail-on-action: "false"
```

**Is Dependabot even still running?** `--dependabot-check` (the Action's `dependabot-check`
input) says, for each alert with a fixed release, whether Dependabot already has a pull request
open for it, and whether Dependabot's version updates look stalled: scheduled in
`.github/dependabot.yml`, yet no pull request for that ecosystem in weeks. In one popular project
(December 2026), weekly uv updates had stopped a month earlier while Dependabot kept opening
pull requests for GitHub Actions and the docs site, so nothing looked wrong. When one of its
pull requests has been open more than 90 days, it adds that this is likely GitHub's automatic
pause, which also stops security updates, and that merging or closing one resumes it. It also
catches a `uv.lock` that no update block covers: GitHub's `pip` ecosystem handles pip,
pip-compile, pipenv and Poetry, and only `package-ecosystem: "uv"` refreshes `uv.lock` through
version updates. Under `pip`, version updates edit `pyproject.toml` only; the `uv.lock` pull
requests such a repository still gets are security updates (a separate repository setting, on
`dependabot/uv/` branches), which only cover packages with an alert. Of 26
popular Python projects with Dependabot version updates configured and alerts that had a fix
(December 2026), 9 had a `uv.lock` and listed `pip` only, and 3 others looked stalled. It reads the
repository's pull requests through GitHub's API, read-only; Dependabot *security* updates are a
setting it cannot see, and it says so.

The repository needs Settings > Actions > General > "Allow GitHub Actions to create and
approve pull requests". With the default `GITHUB_TOKEN`, GitHub does not run your CI on that
pull request: pass a token in `fix-pr-token` for that. The same Action fixes the pins and
parent packages from [Before and after](#before-and-after).

## What the plan handles

- **Your own pin blocks the fix:** it widens that requirement just enough (`==2.31.0` →
  `==2.33.0`, `<3.7` → `<4`), keeping your other clauses, extras and markers.
- **A parent package holds the fix back:** it moves the parent in the same change, the case
  above.
- **The fix needs a newer Python:** it finds the exact floor and verifies it, `>=3.11.5`
  rather than `>=3.11` when that is what the fix needs. Dropping a Python version is your
  call, so the edit goes into the plan only with `--raise-python-floor`. Until then, the
  plan adds the newest fix your current Python allows and says how many alerts it closes.
- **Your `exclude-newer` cooldown hides the fix (uv):** it writes the narrowest exemption,
  for that package and only up to the fix release.
- **Fixing one package moves another one back:** the plan marks it with ⚠ instead of
  calling the plan done.
- **npm: a parent pins the vulnerable version.** When `npm audit fix --force` would move
  the parent back (@tailwindcss/typography 0.5.19 → 0.5.4), the plan adds an `overrides`
  entry scoped to that parent, on the fixed package's own line, and verifies it with npm.
- **One pull request:** the Action's `fix-pr` input opens a single pull request with every
  fix that installs (uv, Poetry and npm), and lists the ones that don't, with the reason.
- **A fix that breaks your project (uv):** with `--test "pytest -x"` (or `fix-pr-test` in the
  Action, which `depquiet init --github` sets up), depquiet runs your command on a copy
  without the plan and with it. When the plan breaks it, a binary search finds the fix that
  does; that fix gets one more try at the newest release your requirements allow, and is
  left out with the failing output if that fails too. On
  [depquiet-green-pr-demo](https://github.com/samuelrojas-dev/depquiet-green-pr-demo/pull/2),
  urwid 4.0.7, the advisory's fix, breaks mypy (it broke mitmproxy's with 63 errors), and
  Dependabot's security updates go to the minimum patched version, which is 4.0.7:

  ```
     ✓ urwid 3.0.3 → 4.2.5: upgrade  (major version change)
       (4.0.7, the advisory's fix, breaks your command; 4.2.5, the newest release your
       requirements allow, passes it)

     🧪 Tested: `mypy && pytest -x -q` passes with the plan; urwid 4.0.7 → 4.2.5: the
        advisory's fix broke it, the newest release your requirements allow passes it
        (7 runs, 14s).
  ```

Every case, with real runs: [Fix plans](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/fix-plans.md).

### On real projects

On a public uv SDK with 71 open Dependabot alerts and `requires-python = ">=3.9"`
(November 2026, run in a disposable VM):

- **Keeping Python 3.9:** 10 packages' fixes install, but only by moving the Python 3.9
  copies of jupyterlab back to 2.3.2, notebook to 6.4.8 and nbconvert to 4.3.0. depquiet
  marks each one with ⚠ instead of calling the plan done.
- **With `--raise-python-floor`:** 21 packages' fixes install together with
  `requires-python = ">=3.11.5"`. Not `>=3.11`: with that floor, uv splits the lock at
  3.11.5 and Python 3.11.0–3.11.4 get beautifulsoup4 4.6.3, from 2018.

Its maintainers had reached the same "raise the floor and relock" change by hand, as had
the maintainers of another uv project whose Dependabot pytest update had failed four times.

<a id="merged-upstream"></a>**Merged upstream.** I used depquiet to find or check these updates. Each project's maintainers merged its pull request in November or December 2026.

| Project | What was merged | How it went |
|---|---|---|
| [MoneyPrinterTurbo](https://github.com/harry0703/MoneyPrinterTurbo/pull/1859) | Updated `python-multipart`, `multidict`, `pyasn1` and `setuptools` | pip-audit went from 8 distinct advisories to 0 across the same 120 runtime packages. |
| [LightRAG](https://github.com/HKUDS/LightRAG/pull/4739) | Refreshed `uv.lock` | pip-audit went from 159 advisories to 1. `diskcache` had no fixed release at the time. |
| [beets](https://github.com/beetbox/beets/pull/7202) | `requires-python = ">=3.11.5"`, one soupsieve 4.1.3 | Merged as proposed. pip-audit: 4 soupsieve advisories before, 0 after. |
| [FinanceDatabase](https://github.com/JerBouma/FinanceDatabase/pull/269) | Lock split by Python: 4.1.3 on 3.11.5+, 2.10 below | The maintainer asked to keep the floor; depquiet learned that split from this review (0.58.0). 6 before, 3 after, all on the 2.10 copy. |
| [Horizon](https://github.com/Thysrael/Horizon/pull/252) | `requires-python = ">=3.11.5"`, one soupsieve 4.1.3 | Merged as proposed. |
| [wagtail](https://github.com/wagtail/wagtail/pull/14831) | `requires-python = ">=3.11.5"`, one soupsieve 4.1.3 | **Broke the nightly install of wagtail in a downstream project** (`>=3.11`). A maintainer fixed it within hours by keeping the floor and setting `[tool.uv] environments`; depquiet now offers that for libraries (0.59.0). |
| [banana-slides](https://github.com/Anionex/banana-slides/pull/684) | Lock split by Python, Python 3.10 still supported | Merged as proposed. |
| [tianshou](https://github.com/thu-ml/tianshou/pull/1360) | Nine locked dependencies with security fixes, minor and patch updates only (December 2026) | Approved by the project's creator within 15 minutes and merged as proposed. The scan went from 144 alerts to 115 in the dev lock. torch and pillow were left for the maintainers. |
| [kev](https://github.com/jaredpalmer/kev/pull/308) | Five locked dependencies with security fixes, minor and patch updates only (December 2026) | pip-audit went from 111 advisories to 50 in `uv.lock`. torch and pillow were left out on purpose. |
| [mlx-audio](https://github.com/Neywa-Labs/mlx-audio/pull/1297) | `filelock` and `opentelemetry-api` in `uv.lock` (December 2026) | pip-audit went from 31 advisories to 0. The maintainer approved it and added a commit that also requires the patched versions for pip installs. |
| [gemini-notebook-mcp-cli](https://github.com/jacob-bd/gemini-notebook-mcp-cli/pull/445) | Eight locked dependencies with security fixes, minor and patch updates only (December 2026) | PyPI's advisory data, each advisory counted once: 76 before, 5 after, none new. The PR also pointed out that `package-ecosystem: "pip"` version updates never refresh `uv.lock`. |
| [TransformerLens](https://github.com/TransformerLensOrg/TransformerLens/pull/2143) | 22 locked dependencies with security fixes, minor and patch updates only (December 2026) | PyPI's advisory data, each advisory counted once: 412 before, 216 after, none new. Merged into `dev`. Updates that need a major version or touch the model stack were left for the maintainers. |
| [EverOS](https://github.com/EverMind-AI/EverOS/pull/719) | Dependabot config: `package-ecosystem: "uv"` instead of `"pip"`, whose version updates never refresh `uv.lock` (December 2026) | Approved by a maintainer, who noted the weekly grouping and exclusions were kept, and merged. The next grouped updates (#746, #752) changed `uv.lock`. |
| [DocETL](https://github.com/ucbepic/docetl/pull/548) | 15 locked dependencies with security fixes, minor and patch updates only (December 2026) | PyPI's advisory data, each advisory counted once: 293 before, 183 after, none new. |

Fixed after a depquiet report: in [h2o-llmstudio #1163](https://github.com/h2oai/h2o-llmstudio/issues/1163)
I reported that its pinned `transformers` 5.15.0 is affected by GHSA-x9r9-c232-4q39 although
scanners don't flag it, fixed in 5.17.0. Another contributor sent the update
([#1166](https://github.com/h2oai/h2o-llmstudio/pull/1166)) and the maintainers merged it on
December 12, 2026.

Also found by depquiet: an organization scan could not read SAP's `db/package-lock.json` in
sailing-analytics because a stray control byte made it invalid JSON, so `npm ci` failed on it
too. The one-byte fix ([#153](https://github.com/SAP/sailing-analytics/pull/153)) was approved
and merged on December 14, 2026.

Not every suggestion was taken: in an issue on nmdc-schema, the maintainer kept `requires-python = ">=3.11"`
because soupsieve reached it only through the dev group, and a higher floor would have cost
downstream packages an install. depquiet now says when that is the case (0.59.0).

Across 18 uv projects (2026-11-12), uv's resolver rejected the nearest fix for 502 of 991
kept alerts (51%); in 81% of the blocked upgrades, a pin in the project's own
`pyproject.toml` was in the way ([study](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/fix-plans.md#can-the-fix-be-installed---check-fixes)).
In a read-only snapshot of popular uv projects (2026-11-20), 40 of the 70 with alerts lock a
vulnerable package that no fixed release reaches on their oldest supported Python
([study](https://github.com/samuelrojas-dev/depquiet/tree/main/research/2026-11-python-floor)).
Rerunning those projects (2026-11-23 and 25), 20 of 98 get a clean fix by Python range with
`requires-python` unchanged: 21 fixes that close 143 alerts on the newer Pythons and 78 on the
older ones, with no advisory the locked release did not have
([study](https://github.com/samuelrojas-dev/depquiet/tree/main/research/2026-11-forked-fixes);
an earlier version of this line said 460, which counted 14 fixes that bring new advisories).

**npm:** on four popular projects (2026-11-21), the
plan, applied to a clone, took npm audit from 154 to 97 vulnerable packages, with no
downgrade and no major upgrade. Where npm audit's only fix was semver-major, it was a
downgrade in 221 of 399 cases in a pilot of 153 lockfiles
([npm study](https://github.com/samuelrojas-dev/depquiet/tree/main/research/2026-11-npm-pilot)). A real fix pull request
opened by the Action on an npm test project:
[depquiet-npm-fixpr-test #1](https://github.com/samuelrojas-dev/depquiet-npm-fixpr-test/pull/1).

## Quick start

```bash
pip install depquiet pip-audit
cd your-project
depquiet                                 # triage: npm, pnpm and Python in one run
depquiet explain GHSA-3jp2-3mrg-2vxc     # why this alert got its verdict
depquiet --check-fixes                   # uv projects: can each fix actually be installed?
depquiet --fix-evidence                  # Python: does your code even load what each fix changed?
depquiet --range-check                   # vulnerable releases the advisory calls clean (Python, Rust, Go, PHP, Ruby, npm)
depquiet --open-ranges                   # leads: releases past an advisory range that never named a fix
depquiet --fix-plan plan.diff --fix-plan-report plan.md   # uv, Poetry, npm: the diff, and a pull request description
depquiet advisory GHSA-w23q-4hw3-2pp6    # maintainers: which published versions does an advisory really flag?
depquiet org microsoft                   # every active repo of an org: what scanners miss (read-only)
```

`depquiet org` reads each active repository's root lockfiles and Dependabot config through
GitHub, without cloning or running anything, and reports locked releases an advisory's range
wrongly leaves out (every scanner calls them clean) and `uv.lock` files Dependabot never
refreshes because only `pip` is configured. Run with `--deep` over 85 large organizations
(December 2026): 13,455 lockfiles and requirement files in 5,138 active repositories, 93 of them
on a release every scanner calls clean, in 63 repositories at 21 companies and projects. For
transformers and nltk none of them reaches the bug; for lmdb, 3 of 4 repositories open LMDB files
([the study](https://github.com/samuelrojas-dev/depquiet/blob/main/benchmarks/org_scan/README.md)). Add `--deep` to read lockfiles in subdirectories too (monorepos): it lists each
repository's files with a tree-only shallow clone, skipping test fixtures and vendored code.
Set `GITHUB_TOKEN` for the API rate limit.

If the plan includes edits to your requirements, apply them with `git apply plan.diff`, then
run the lock command the plan prints. To apply the verified plan in one step, use `depquiet --fix`.

```bash
depquiet init --github   # writes the workflow: a weekly fix pull request, tested with your own pytest or mypy
```

Reads `uv.lock`, `poetry.lock`, requirement files, `package-lock.json`, `pnpm-lock.yaml` and
`yarn.lock`, `bun.lock`, or the output of `uv audit`, govulncheck, Trivy, Grype, Snyk, Dependabot and SARIF tools.
Runs locally, no account, MIT. All inputs: [Supported inputs](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/inputs.md).

## What other scanners miss

- **A release that really clears the alerts.** Each alert names its fix, and the highest one can still be vulnerable:
  PostgreSQL's Java driver 42.1.0 has one fixed in 42.3.3, which still has the SQL injection CVE-2024-1597. depquiet
  checks [the release it tells you to
  take](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/triage.md#the-release-it-tells-you-to-take), and
  names one without known vulnerabilities, or says what stays.
- **Releases that an advisory leaves out.** Add `--range-check` to find installed or locked releases an advisory's
  range leaves out that still have the code its fix removes (Python environments, `Cargo.lock`, `go.mod`,
  `composer.lock`, `Gemfile.lock`, `package-lock.json`). At least 6,049 public repositories lock such a release, 2,138
  of them on transformers 5.9 to 5.16 ([the
  study](https://github.com/samuelrojas-dev/depquiet/blob/main/benchmarks/range_check/README.md); [the
  write-up](https://dev.to/samuelrojasdev/your-vulnerability-scanner-says-clean-sometimes-its-wrong-and-heres-why-2n9c)).
- **Advisories with a wrong range.** Every scan checks your lockfiles, offline, against the [advisory ranges the study
  found wrong](https://github.com/samuelrojas-dev/depquiet/blob/main/corrections/README.md): 174 corrections sent to
  GitHub (25 merged so far, 6 withdrawn), 17 confirmed by the package's maintainer, plus 12 of other people's that it
  checked and confirmed. For the ones still open, it names the release to upgrade to while GitHub reviews them. They
  are also published as OSV records. A [study of 12,943 advisory
  entries](https://github.com/samuelrojas-dev/depquiet/tree/main/research/2026-12-fixed-versions) found 12 more whose
  fixed release does not contain the fix.
  [Another](https://github.com/samuelrojas-dev/depquiet/tree/main/research/2026-12-late-ranges) found 29 whose range
  starts too late, leaving out older releases with the same vulnerable code; the releases left out of the node-tar and
  glob-parent advisories alone had about 37 million npm downloads in one week.
- **[Alerts about another product](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/wrong-packages.md).**
  pip-audit reports a bug in Selenium Server, a Java program, for the `selenium` Python package. depquiet filters it.
- **[Vulnerable programs inside a
  package](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/bundled-programs.md).** `npm audit` finds
  nothing in `deno` 2.5.0, which installs a Deno with 16 known vulnerabilities, because their advisories name only the
  Rust crate. It is the same for 60 advisories (8 critical) and 17 packages, among them `@microsoft/kiota` and `mise`.
  The biggest of those programs is [Node.js
  itself](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/node-runtime.md). `npm install node@22.10.0`
  installs one with 72 known vulnerabilities, one of them used in real attacks, and `npm audit` answers "found 0
  vulnerabilities". PyPI's `nodejs-wheel-binaries` and `playwright` carry it too. It also finds [62 Chromium bugs used
  in real attacks](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/electron.md) in the Electron you lock,
  59 of them in no advisory that names it, the same bugs in [the browser your Playwright or Puppeteer
  installs](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/browsers.md), and [exploited code in 20
  packages](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/unnamed-packages.md) whose advisory names
  another one, such as `spring-cloud-gateway-server`.
- **[PHP applications, by the name their advisories
  use](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/applications.md).** One in four PHP advisories names
  an application no lockfile is expected to hold: a shop on Magento 2.4.7 locks it under another name, so OSV.dev
  answers 0 alerts for it, and 100 under the right one, two of them used in mass attacks. It is the same for Adobe
  Commerce, Mautic and Concrete CMS, and for Moodle, Grav, Snipe-IT and others, whose own lockfile never lists them.
- **[Go advisories that name the wrong module
  path](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/module-paths.md).** 30 of GitHub's put a 2.x or
  later range on `github.com/foo/bar` when that major exists only as `github.com/foo/bar/v2`, so Dependabot reports
  those releases clean (argo-cd, nats-server, centrifugo, traefik and others), and 19 name a package instead of its
  module (`golang.org/x/net/html`, `go-chi/chi/v5/middleware`, OpenTelemetry's `baggage`). For 4 of the first, no
  database names the right module. Corrections for 35 are at GitHub so far: six applied by GitHub (OpenList, chi,
  Zarf, juju/utils, Argo CD and Git LFS), three approved by the package's maintainer (OpenList, Zarf and Juju).
- **[The forks you build](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/not-checked.md).** It reads their
  code. When `go.mod` replaces a module with a fork, `govulncheck` looks for the fork's name, which no advisory has,
  and answers "No vulnerabilities found" even if the fork has the vulnerable code. depquiet compares that code with
  the fix of each advisory, and says that it has the fix, that it lacks it, or that nobody can tell. A project that
  builds `golang.org/x/net` from GitHub, at the commit of release 0.17.0, gets 21 alerts; `osv-scanner` 2.8.1 answers
  "No issues found". We asked it about 13,723 published releases without their number: 98.9% of its answers were
  right, and for 46% of the releases it said that nobody can tell ([the
  measurement](https://github.com/samuelrojas-dev/depquiet/blob/main/benchmarks/fork_check/README.md)). Those are
  listed: every scan ends with three counts, packages with alerts, without, and not checked.

## Use it from a coding agent (MCP)

Coding agents already try to work out by hand why a Dependabot fix won't install. depquiet
ships an MCP server so they can ask it instead, and get an answer checked with the
project's resolver rather than a guess.

![Claude Code asks depquiet to plan the fixes for a public uv project: the plan raises requires-python to 3.11.5 and verifies it with uv](https://raw.githubusercontent.com/samuelrojas-dev/depquiet/main/docs/demo/mcp-demo.gif)

Claude Code with depquiet on a public scientific Python project (`requires-python
>=3.10`): 105 alerts, 77 to fix. After the user agrees to drop old Pythons, the plan
raises `requires-python` to 3.11.5, not 3.11, because every patched soupsieve needs 3.11.5,
and the whole change resolves with uv. The wait while depquiet resolves is sped up.

```bash
pip install 'depquiet[mcp]' pip-audit
claude mcp add --transport stdio depquiet -- depquiet-mcp   # Claude Code
```

With uv, without installing anything: `uvx --with 'mcp>=2.3,<3' --with pip-audit depquiet mcp` (that is how
the [MCP Registry](https://registry.modelcontextprotocol.io) entry runs it). `depquiet mcp`
and `depquiet-mcp` are the same server.

Other clients (Cursor, VS Code, Claude Desktop) take the usual entry:

```json
{ "mcpServers": { "depquiet": { "command": "depquiet-mcp" } } }
```

Two tools; neither edits the project:

- **`triage_alerts(path)`**: the scan, per alert: verdict, why (dev-only, test-only,
  unreachable), fix version, and which Pythons a vulnerable locked copy serves.
- **`plan_fixes(path, raise_python_floor=false, include_filtered=false, test_command=null)`**:
  the verified plan for uv, Poetry and npm projects: the diff, the lock command, what else
  the lock moves, downgrades, and whether raising `requires-python` would let more fixes in.
  When it would, the result says so, and the agent is told to ask the user before passing
  `raise_python_floor=true`. On a uv project, `test_command` (`"pytest -x -q"`) runs the
  project's own check against the plan, and a fix that breaks it is left out with the
  failing output, so the agent only proposes fixes that pass.

Neither tool edits the project: the plan is checked on a temporary copy, and the agent
applies the diff or runs the command when the user agrees. As with the CLI, resolving
can build source distributions, so point it at projects you would resolve yourself.

## Triage: which alerts reach production

depquiet also sorts alerts into ACTION, REVIEW and FILTERED. It filters one kind of alert on
its own: what only your development tools install, read from the lockfile and dependency
groups. Everything else is kept, with the direct dependency that brings it in: an alert is
only dismissed when the lockfile proves it.

`pip-audit` on popular Python projects, at the commits that were their head on 2026-11-11,
audited again on 2026-11-15 with depquiet 0.47.0:

| Project | pip-audit alerts | Only reach dev tooling | Left to look at |
|:--|--:|--:|--:|
| [saleor](https://github.com/saleor/saleor) | 21 | 14 | 7 |
| [zulip](https://github.com/zulip/zulip) | 49 | 26 | 23 |
| [mlflow](https://github.com/mlflow/mlflow) | 21 | 14 | 7 |
| [langflow](https://github.com/langflow-ai/langflow) | 80 | 13 | 67 |
| [PostHog](https://github.com/PostHog/posthog) | 269 | 8 | 261 |

On npm, `npm audit --omit=dev` already does this: depquiet matches it row for row on the
projects measured, and adds which direct dependency brings each kept alert in. Method and
the other projects: [Benchmarks](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/benchmarks.md). The rules: [How triage works](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/triage.md).

![depquiet on a small Express app: npm audit, then depquiet, then depquiet explain](https://raw.githubusercontent.com/samuelrojas-dev/depquiet/main/docs/demo/demo.gif)

The recording is a small Express app, where most of the noise is packages the app never
imports. Every line is real command output ([how it's made](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/demo/make_demo.py)).

### Conservative by design

depquiet would rather let a false positive through than dismiss a real vulnerability:

- **Malware is never filtered.** A hijacked release runs when it is installed, also as a
  development dependency nothing imports, so no filter, policy or baseline applies to it
  ([Malware](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/malware.md)).
- **Transitive dependencies are judged by their parents.** Your code never imports
  `path-to-regexp`; Express does. depquiet reads your manifests and lockfiles to find the
  direct dependencies that pull a package in, and keeps the alert if your code imports any
  of them. See [Direct vs. transitive](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/triage.md#direct-vs-transitive-dependencies).
- **Unknown means not filtered.** If no manifest or lockfile says whether a package is direct
  or transitive, or a file fails to parse, the alert is not filtered on reachability.
- **Declared but never imported is not proof.** Frameworks load packages your code never
  imports: Django its database driver, `transformers` the `accelerate` you declared,
  Sequelize the `pg` named by its dialect. No lockfile records those edges, so a production
  dependency your code does not import goes to review instead of being dismissed, and so
  does everything it brings in: `uvicorn` started from the command line is never imported,
  yet `h11` parses every request.
- **Production paths override development labels.** A package listed in `devDependencies`
  is still kept when a production dependency also pulls it in. A transitive package
  imported by the application is kept even when its declared parent is unused.
- **Import-level, not call-graph.** Reachability means "the package enters your app", not
  "the vulnerable function is called". It removes packages your app never loads; it does not
  prove an imported package's vulnerable function is unused. For Go, pipe in
  `govulncheck -format json ./...`: depquiet then uses its call graph instead, with the call
  path for each called vulnerability ([Supported inputs](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/inputs.md#govulncheck)).

### Is the fixed code even loaded? (Python)

`--fix-evidence` reads the files each advisory's fix commit changed and checks, in your
`.venv`, whether your imports load them. On the demo project:

```console
   • urwid  1 alert  FIX: update to 4.0.7
     CVE-2026-103022
     🟢 fix changes urwid/display/web.py: your code imports urwid, which does not load
        urwid.display.web; only using urwid.display.web or urwid.web_display would, and
        nothing does.
```

It is evidence, not a filter: no alert changes verdict. On five large projects (posthog,
langflow, mitmproxy, mlflow, saleor; 422 alerts), 65% of the fixes with a verdict change code
the project loads and 22% code it never loads, mostly dev tools
([the benchmark](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/fix-evidence.md#eight-popular-projects)). Loaded chains, imports inside
functions, lazy loaders, entry points and names in your settings are all followed, and each
line says which one it found. On mitmproxy's 51 alerts: 15 loaded or imported, 3 can load
later, 30 not loaded (urwid's web display and the dev tools), 3 with no fix commit (most read
one release after the lock's; the page has the details). [Fix evidence](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/fix-evidence.md).

### What it is not

depquiet's triage works at the level of packages, not functions. It cannot tell you that an
imported package's vulnerable function is never called; Snyk, Endor Labs and, for Go,
`govulncheck` go further there. So does GitHub: since October 2026, Dependabot's
[reachability analysis](https://github.blog/changelog/2026-10-28-prioritize-dependabot-alerts-with-reachability-analysis/)
(public preview, JavaScript and TypeScript, GitHub Enterprise Cloud) looks for a call path
to the vulnerable function. Where you have it, it is the deeper verdict for those projects.
None of these plan the fix: which requirement, Python floor or lock change closes the alert,
verified with the resolver. If your project is on uv, `uv audit --no-dev` gives you the
plain dev/production split natively; depquiet adds every group judged by name, the
dependency path, EPSS and mixed npm/Python repositories.

## Compared to

| | depquiet | Dependabot alerts + reachability (preview) | `uv audit --no-dev` |
|:--|:--|:--|:--|
| Fixes | one plan for all fixes, with the requirement, Python floor and lock changes, verified together (uv, Poetry) | security update pull requests, one per package; fails when the fix does not resolve | no |
| When a fix is blocked | names the blocker and the change that lifts it, verified | names the conflicting dependency in the failed update's message | no |
| Warns when the fix moves other packages back | yes | not documented | no |
| Reachability | package level, 10 ecosystems; function level for Go from govulncheck's report | function level, JS/TS | no |
| Is the fix's code loaded | Python: the modules the fix commit changed, followed through your imports in your `.venv` | no (the function-level preview covers JS/TS) | no |
| Dev-only alerts | every group, by name and lockfile | a runtime/development scope on each alert | excluded (uv groups) |
| Where it runs | anywhere: CLI, any CI, any scanner's report | GitHub (Enterprise Cloud for the preview) | anywhere |

Read from each tool's documentation in November 2026; preview features change.

## Documentation

| Page | What is in it |
|:--|:--|
| [Fix plans](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/fix-plans.md) | `--check-fixes`, `--fix-plan`, `--test`, `--raise-python-floor`, `--fix-filtered`, Poetry, `fix-pr`, `exclude-newer`, `--fix` |
| [How triage works](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/triage.md) | signals, workspaces, reachability per language, direct vs. transitive |
| [Malware](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/malware.md) | hijacked releases in your lockfiles, `depquiet history` for the ones that were there before, false alarms, and what other scanners say |
| [Fix evidence](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/fix-evidence.md) | `--fix-evidence`: is the code an advisory's fix changed loaded by your imports (Python) |
| [Check an advisory](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/advisory.md) | `depquiet advisory ID`: which published versions an advisory flags, and ranges that match nothing, fixes never published, Go versions no commit has |
| [Range check](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/range-check.md) | `--range-check`: installed releases an advisory's range leaves out that still have the code its fix removes (Python, Cargo.lock, go.mod, composer.lock, Gemfile.lock, package-lock.json) |
| [Open ranges](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/open-ranges.md) | `--open-ranges`: locked releases from the year after an advisory range that names no fix ended, offline, in seven ecosystems; leads to check, off by default |
| [Advisory corrections](https://github.com/samuelrojas-dev/depquiet/blob/main/corrections/README.md) | advisory ranges found wrong and checked by hand: checked on every scan (`--no-corrections` to skip), and published as OSV records |
| [Go module paths](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/module-paths.md) | Go advisories that give a 2.x or later range under a path that major was never published under: checked on every scan, offline |
| [Programs inside a package](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/bundled-programs.md) | npm and PyPI packages that install a program whose advisories name another registry: checked on every scan, offline |
| [The Node.js inside your packages](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/node-runtime.md) | npm's `node`, PyPI's `nodejs-wheel-binaries` and `playwright`, pnpm's own runtime: Node.js's vulnerabilities, on every scan, offline |
| [Exploited Chromium bugs in Electron](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/electron.md) | the ones `npm audit` does not report for the release you lock, and the release that fixes them |
| [The browser your Playwright or Puppeteer installs](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/browsers.md) | its bugs used in real attacks, unless only your tests use it |
| [Exploited code under another name](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/unnamed-packages.md) | packages that hold the code of an exploited vulnerability whose advisory names another package |
| [PHP applications](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/applications.md) | Magento, Moodle, Mautic and others, checked by the name their advisories use, which no lockfile holds |
| [Wrong packages](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/wrong-packages.md) | Alerts filtered because the advisory is about another product |
| [What could not be checked](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/not-checked.md) | packages from git, a URL, a branch or a fork: how their code is compared with the fix, how often that is right, which are listed as not checked, and what other scanners say |
| [Names that nobody has](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/names.md) | `depquiet names`: names that your project, your dependencies, your documents or your MCP servers ask PyPI or npm for and anybody could take, or that somebody else took, addresses of GitHub whose account is not there, domains that nobody has registered, and Go modules whose domain somebody else may have now |
| [AI models that are switched off](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/models.md) | `depquiet models`: the models that your code asks for, and the ones that your packages choose when you do not. `depquiet rehearse`: your program on the day they go |
| [Online services that shut down](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/services.md) | `depquiet services`: the APIs that your code and your packages call and that their makers close, with the day |
| [Supported inputs](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/inputs.md) | scanners, lockfiles, OSV.dev, npm component evidence |
| [Command-line reference](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/cli.md) | usage examples, `diff`, `explain`, `stats`, `init`, licenses, suppressions, KEV, HTML, baselines, `--fail-on` |
| [CI integration](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/ci.md) | the GitHub Action, its inputs and outputs, exit codes |
| [SBOM and OpenVEX](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/sbom-and-vex.md) | CycloneDX, SPDX, SBOM import, OpenVEX |
| [Configuration and policy engine](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/configuration.md) | `.depquiet.yaml`, policy rules |
| [Community templates](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/templates.md) | the 20 built-in templates, writing your own |
| [Benchmarks](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/benchmarks.md) | every measurement behind the numbers above |
| [Studies](https://github.com/samuelrojas-dev/depquiet/tree/main/research) | what came up on the way: [the AI model you get when you do not choose one](https://github.com/samuelrojas-dev/depquiet/tree/main/research/2026-12-default-models), [20 AI guards on the day that the model behind them is switched off](https://github.com/samuelrojas-dev/depquiet/tree/main/research/2026-12-ai-guards), and [git hooks that put an old version in the commit](https://github.com/samuelrojas-dev/depquiet/tree/main/research/2026-12-git-hooks) |

## Install

```bash
pip install depquiet pip-audit        # pip-audit audits Python projects
pip install 'depquiet[mcp]'           # with the MCP server
```

## License

MIT

## Contributing

depquiet is designed to grow through community templates. Every template you contribute adds context that helps developers decide on an alert faster.

See [CONTRIBUTING.md](https://github.com/samuelrojas-dev/depquiet/blob/main/CONTRIBUTING.md) for guidelines.
