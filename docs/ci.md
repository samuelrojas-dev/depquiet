# CI integration

The GitHub Action, exit codes and manual CI setup.

**Alerts without a severity.** pip-audit and uv audit report no severity, so their
alerts show `unknown` (`"severity": "unknown", "severity_known": false` in `--json`;
`unknown` in SARIF properties, SBOM ratings, the summary and HTML report).
`--fail-on high` or `critical` counts those as meeting the threshold and says so on
stderr: a placeholder must never let a critical advisory through. For the same reason,
an ACTION alert without a severity is a SARIF `error` and a GitHub annotation `failure`. Use `--fail-on none`
to never fail, or a scanner that reports severity (npm audit, Grype, OSV.dev, an SBOM
with ratings) to gate on it.

## Exit codes

- `0` — No ACTION items at or above the `--fail-on` threshold (safe to pass)
- `1` — ACTION items found at or above the threshold (fail the build). [Malware](malware.md)
  counts whatever the threshold, except with `--fail-on none`
- `2` — Nothing was scanned: no supported manifest or lockfile, a lockfile that needs
  OSV.dev while `--offline` is set, or an input that cannot be read (`--stdin`,
  `--from-sbom`, `--kev-file`, `--baseline`). depquiet never reports an unscanned project
  as clean.
- `3` — depquiet itself failed: an unexpected error, which is a bug. It prints one line to
  report and never counts as a clean scan; `DEPQUIET_DEBUG=1` shows the traceback.

A fork whose [code lacks a fix](not-checked.md) is an ordinary alert, and counts. A package that could not be
checked is listed, and does not change the exit code. To stop a build on one, read `not-checked` from the Action
or `packages` from `--json`.

## Set it up in one command (`depquiet init --github`)

```bash
depquiet init --github
```

writes `.github/workflows/depquiet.yml` for the project: every Monday (and on demand), one
pull request with the fixes that resolve together (uv, Poetry or npm projects) and the
dashboard issue. On a uv project where pytest is a requirement with a test folder or its
own configuration, it sets `fix-pr-test: "pytest -x -q"`; with mypy configured as well,
`mypy && pytest -x -q` (on mitmproxy, urwid 4 broke mypy and left the tests passing); with
only mypy, `mypy`. A fix that breaks the command stays out of the pull request. A project without one
of those locks gets a workflow that scans and keeps the dashboard. It then prints the one
repository setting the pull request needs ("Allow GitHub Actions to create and approve pull
requests"). `--force` overwrites an existing file.

## GitHub Actions (Marketplace)

```yaml
- name: Triage vulnerabilities
  uses: samuelrojas-dev/depquiet@v0
  with:
    sarif: results.sarif
    policy: .depquiet-policy.yaml
    sbom: sbom.cdx.json
```

The action installs the depquiet version of the tag you reference, plus pip-audit for Python projects (`install-pip-audit: false` to skip; uv and Poetry when `check-fixes` or `fix-pr` need them, all three at pinned versions: pip-audit 2.10.1, uv 0.13.8, Poetry 2.5.1, unless the runner already has uv or Poetry), runs it, uploads SARIF to GitHub Code Scanning, uploads the SBOM as a build artifact, and fails the build if ACTION items are found. A repository with npm and Python dependencies is scanned for both, and its other lockfiles (`composer.lock`, `Gemfile.lock`, `go.sum`, `Cargo.lock`...) through OSV.dev; `scanner: uv` (or `npm`, `pnpm`, `pip`) limits it to one.

The action automatically writes a **Job Summary** to the PR checks page with severity badges, EPSS scores, fix versions, and a filtered breakdown.

`fix-evidence: true` adds, under each Python alert, the files its fix commit changed and
whether the project's imports load them ([Fix evidence](fix-evidence.md)); it changes no
verdict. With `fix-pr` or `dashboard`, the pull request and the dashboard issue get an "Is
the fixed code loaded?" table. On a uv project without a `.venv`, depquiet syncs a temporary
one from `uv.lock`: trusted code only, like `check-fixes`.

`range-check: true` adds what no other scanner reports: releases an advisory's version range
leaves out that still have the code its fix removes, in Python environments, `Cargo.lock`,
`go.mod`, `composer.lock`, `Gemfile.lock` and `package-lock.json` ([Range check](range-check.md)). The findings get
their own table in the Job Summary and, with `sarif`, become code scanning alerts on the
lockfile. It never filters an alert or changes the exit code.

```yaml
- uses: samuelrojas-dev/depquiet@v0
  with:
    sarif: results.sarif
    range-check: true
```

For a uv project, `check-fixes: true` adds a "Can the fixes be installed?" table to the Job
Summary: each upgrade uv's resolver accepts, with the command, and each it rejects, with what
blocks it (your own pin, another package's pin, a Python floor or a cooldown). It installs uv
if the runner has none. It runs `uv lock`, which can execute build hooks, so enable it on
pushes and on pull requests from your own branches, not on `pull_request_target` or any job
that holds secrets while checking out outside contributions.

```yaml
- uses: samuelrojas-dev/depquiet@v0
  with:
    check-fixes: true
```

`dependabot-check: true` adds a job summary section on what Dependabot is doing about the
fixable alerts: which already have an open Dependabot pull request, which have none, and whether
its version updates for this project's ecosystem look stalled. It uses the workflow token,
read-only.

**Action inputs:** `path`, `scanner`, `epss-threshold`, `offline`, `sarif`, `templates`, `policy`, `sbom`, `sbom-format`, `from-sbom`, `ignore`, `license`, `baseline`, `kev`, `kev-file`, `html`, `annotations`, `vex`, `diff-base`, `pr-comment`, `check-fixes`, `fix-evidence`, `range-check`, `dependabot-check`, `fail-on-action`, `fail-on`, `python-version`, `install-pip-audit`, `fix-pr`, `fix-pr-test`, `fix-pr-branch`, `fix-pr-token`.

**Action outputs:** `total`, `action`, `review`, `filtered`, `malware` (alert counts), `not-checked` (locked
packages that [no advisory could be compared with](not-checked.md)), `sarif-file` and
`sbom-file` (paths, when generated), `diff-new` and `diff-fixed` (when `diff-base` is set),
`fix-pr-url` (when `fix-pr` opened or updated a pull request).

```yaml
- uses: samuelrojas-dev/depquiet@v0
  id: depquiet
  with:
    fail-on-action: "false"
- env:
    ACTION_COUNT: ${{ steps.depquiet.outputs.action }}
  run: echo "$ACTION_COUNT alerts need action"
```

> **Note:** `fail-on` (severity-based) supersedes `fail-on-action` (boolean). When `fail-on` is set, `fail-on-action` is ignored.

`fail-on-action: false` only permits vulnerability findings. Scanner failures still fail
the step. Diff summaries and PR comments use the saved scan, including when findings
cause the scanning step to fail; they do not run another scan.

### Dashboard issue (`dashboard`)

With `dashboard: "true"`, the Action keeps one issue, **depquiet: dependency alerts**, that
gives every vulnerable package a state and what to do about it, updated on every run:

- **Fixed in the fix pull request**, with its link (when `fix-pr` is on), and a warning when
  the fixes only fit by moving other packages back.
- **Held back by another package**, grouped by that package, when its newest release on PyPI
  still leaves the fix out: only a change there unblocks it, nothing in your project can.
- **Needs a change in your project**, with the verified option (`requires-python`, or
  `[tool.uv] environments` for a library). This includes a fix held back through a package whose
  newest release does allow it: something else in the project keeps uv from moving to it.
- **No fixed version reported**, and **deprioritized** (development-only, test-only, ...),
  which depquiet never dismisses.

```yaml
permissions:
  contents: write
  pull-requests: write
  issues: write
steps:
  - uses: actions/checkout@v4
  - uses: samuelrojas-dev/depquiet@v0
    with:
      fix-pr: "true"
      dashboard: "true"
      fail-on-action: "false"
```

Real run on [depquiet-floor-test](https://github.com/samuelrojas-dev/depquiet-floor-test/issues/4),
a demo branch with old pillow and soupsieve plus semgrep: 71 advisories in 5 packages; 68 fixed
in [one pull request](https://github.com/samuelrojas-dev/depquiet-floor-test/pull/3) (two of
the fixes need a newer Python, which is why Dependabot could not open them), and 3 held back by
semgrep. On wagtail's main branch the same section names semgrep as what holds back mcp,
opentelemetry-api and wcmatch (8 advisories).

The issue comes from depquiet's own scan of the lockfile, not from the Security tab: a
workflow's `GITHUB_TOKEN` gets 403 on the Dependabot alerts API, with or without
`security-events`. Counts can differ a little from GitHub's.

## Was malware ever locked here? (`depquiet history`)

After an attack like the one on axios or pymilvus, this says whether any lockfile in the
repository's history named a malicious release, on any branch ([Malware](malware.md)). It fails
when one did. `fetch-depth: 0` matters: without it the checkout has only the last commit, and
depquiet says that it cannot tell (exit code 2).

```yaml
name: malware history
on:
  schedule: [{cron: "17 6 * * *"}]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  history:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false
      - run: pipx run depquiet history --since "3 months ago"
```

## Do you ask PyPI or npm for a name that nobody has? (`depquiet names`)

It fails when there is one, when somebody else has it with almost nothing inside, when somebody took it after you wrote it, or when
npm took it away because it was malware ([Names](names.md)), and when they do not answer (exit code 2). It needs nothing installed, and the history to know since when
your files have each name:

```yaml
name: names
on:
  schedule: [{cron: "17 6 * * 1"}]
  pull_request:
    paths: ["**/pyproject.toml", "**/requirements*.txt", "**/package.json", "**/*.md", "**/*mcp*.json"]
permissions:
  contents: read
jobs:
  names:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false
      - run: pipx run depquiet names
      - run: pipx run depquiet names --scope @acme  # when you publish packages of a scope of npm
```

## Does an AI model you use go away? (`depquiet models`)

It fails when your code asks for a model that is off or goes in the next 30 days, by its name or by
leaving the choice to a package ([AI models](models.md)). It needs the packages installed, and no key:

```yaml
name: ai models
on:
  schedule: [{cron: "17 6 * * 1"}]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  models:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@v6
      - run: uv sync --frozen
      - run: uvx depquiet models --within 30
```

## Does a service that you call shut down? (`depquiet services`)

It fails when your code calls an API that is closed or closes in the next 30 days
([online services](services.md)). It needs no key and no packages. Add it to the job above:

```yaml
      - run: uvx depquiet services --within 30
```

## In a git hook

With [pre-commit](https://pre-commit.com), this stops a commit that adds a dependency with an alert to fix. It
runs when a lockfile or a requirements file changes:

```yaml
repos:
  - repo: local
    hooks:
      - id: depquiet
        name: depquiet
        language: python
        additional_dependencies: [depquiet]
        entry: depquiet --path .
        pass_filenames: false
        files: (lock(\.json|\.yaml)?|requirements.*\.txt|go\.mod)$
```

Use 0.118.1 or newer. Git lends its hooks the index of the commit that it is making, and any `git clone` there can
change the commit. depquiet does not pass that index on to pip-audit, npm and the others that it starts. Many tools do
([the study](../research/2026-12-git-hooks/README.md)).

## GitHub Actions (manual)

```yaml
- name: Triage vulnerabilities
  run: |
    pip install depquiet
    depquiet --sarif results.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```
