# Fix plans

`--check-fixes`, `--fix-plan` and the Action's `fix-pr`: what to change so the fixes install, verified with the project's own resolver.

## Try a fix plan with uv

From the directory that contains your `uv.lock`, run

```bash
uvx --with pip-audit depquiet --fix-plan
```

depquiet uses a temporary copy to check which updates uv can install together. If it finds
a plan, it prints the proposed changes. An exit code of `1` means the scan found actionable
alerts at or above the configured threshold.
[See an example pull request](https://github.com/samuelrojas-dev/depquiet-fixpr-test/pull/1).

LightRAG merged a `uv.lock` update that a contributor checked with depquiet. The pull
request reports that `pip-audit` found 159 advisories before the update and one afterward.
[Read the LightRAG pull request](https://github.com/HKUDS/LightRAG/pull/4739).

Tried the command on your own project? [Tell us whether you'd apply the change it suggested](https://github.com/samuelrojas-dev/depquiet/issues/new?template=fix_plan_feedback.yml).

## Can the fix be installed? (`--check-fixes`)

"Update to 1.45.1" is only advice until the rest of your pins allow it. For a project with a
`uv.lock`, `--check-fixes` asks uv's own resolver, with `uv lock --dry-run --upgrade-package`,
whether each alert still shown can be fixed, and prints what blocks it if not. Nothing is
written. On saleor, both alerts that survive triage turn out to be blocked:

```
$ uv audit --frozen --output-format json | depquiet --stdin --check-fixes

🔴 ACTION REQUIRED: 2 alerts
   • GHSA-3jp2-3mrg-2vxc  oauthlib  FIX: update to 4.0.1
     ✗ fix check: blocked: `oauthlib` was filtered by `exclude-newer-package` to only include
       packages uploaded before 2026-09-28T06:02:00Z. The requested version, v4.0.1, was
       published at 2026-10-31T09:52:56.206Z. ...
   • GHSA-xcq7-p3pf-p88h  opentelemetry-api  FIX: update to 1.45.1
     ✗ fix check: blocked: Because opentelemetry-semantic-conventions==0.58b0 depends on
       opentelemetry-api==1.37.0 and your project depends on opentelemetry-api==1.45.1, ...
```

The first is saleor's own supply-chain cooldown; the second needs
`opentelemetry-semantic-conventions` upgraded in the same step. A fix that resolves prints
`✓ fix check: resolves (uv lock --upgrade-package pkg==version)`. Each check is one
resolution against the package index, so it needs uv and network access; the JSON report
has a `fix_check` object per alert.

**Measured on 18 uv projects** (2026-11-12, at their head; script, raw output and every
resolver message in [`benchmarks/fixcheck_study`](https://github.com/samuelrojas-dev/depquiet/tree/main/benchmarks/fixcheck_study/)). Each kept
alert was checked against its own nearest fix; each package also against its highest fix, taken as
the one upgrade that clears all of its alerts ([it is not always](triage.md#the-release-it-tells-you-to-take)):

| | Kept alerts | Packages |
|:--|--:|--:|
| With a fix version | 991 | 175 |
| Fix resolves | 489 | 103 |
| **Fix blocked** | **502 (51%)** | **72 (41%)** |

What blocks the 72 package upgrades, read from uv's messages:

- 45: the project's own pin on that same package (`posthog requires aiohttp==3.13.5`).
- 13: another package's pin. depquiet retried each with that package upgraded in the same
  step; none resolved, because in all 13 the project pins that package too (`posthog
  requires lxml==6.0.2`, which holds `lxml-html-clean`).
- 9: a Python version newer than the oldest the project supports; 2: the project's own
  `exclude-newer` cooldown; 3: not told apart from uv's message.

So 58 of the 72 (81%) come down to a pin in the project's own `pyproject.toml`, directly or
one step away. None failed for network or build reasons. Blocked does not mean unfixable:
it means the scanner's "update to X" is not enough, and the pin to widen is the answer.

For each block, `--check-fixes` says what to do next: the requirement of yours to widen, or
the blocking package and the pin that holds it, or the Python floor or cooldown. When
upgrading the blocking package in the same step resolves, it prints the command
(`uv lock --upgrade-package a==1.2 --upgrade-package b`).
The study ran in a disposable VM, for the reason below.

`uv lock` can run code: when a package (your project included) computes its metadata with a
`setup.py` or another build hook, uv executes it to find its dependencies. `--check-fixes`
does nothing `uv lock` would not do in the same checkout, but run it only on code you
trust, and not in CI jobs that check out pull requests from outside contributors.

## One verified change for all the fixes (`--fix-plan`)

`--check-fixes` says, per package, whether the fix installs and what blocks it. `--fix-plan`
answers the next question: what do I change so the fixes install, together?

```bash
depquiet --fix-plan plan.diff     # or --fix-plan alone to print the diff
git apply plan.diff
uv lock --upgrade-package ...     # the command it prints
```

For a uv project it:

1. widens each requirement of yours that blocks a fix, just enough (`==2.31.0` → `==2.33.0`,
   `<3.7` → `<4`, `<=6.5.10` → `<=6.6.1`; other clauses, extras and markers stay as written);
2. when another package holds a fix back and you pin that package, lets uv pick a version of
   it that allows the fix, and pins that version in your style;
3. applies everything to a **temporary copy** of the project and runs `uv lock --dry-run` with
   all the upgrades at once. If they don't fit together, it keeps each fix that still
   resolves with the ones already kept and reports the rest with uv's reason.

Nothing in the project is changed. What is verified is resolution only: whether your code
works with the new versions, a major version change above all, is for your tests to say.
Like `--check-fixes`, it runs `uv lock`, so use it on trusted code.

Real run on a small project pinning `requests==2.31.0` and `botocore==1.29.0` (which caps
`urllib3` below 2):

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

After `git apply` and that command, pip-audit reports no known vulnerabilities in the
project's dependencies.

The plan also names everything else the verified lock moves, because a reviewer sees it in
the lockfile diff: a parent that has to move with a fix without any requirement change, and
packages that nothing requires any more. On a project locked at oaklib 0.7.4, which caps
setuptools below 82:

```
🔧 Fix plan
   ✓ setuptools 81.0.0 → 83.0.0: upgrade  (major version change)

   It also changes uv.lock:
     · oaklib 0.7.4 → 0.7.5
     · appdirs 1.4.4 (removed: nothing requires it any more)
     · eutils 0.6.1 (removed: nothing requires it any more)
     ...
```

When only the lockfile moves, there is no diff to write, and depquiet says so.

A resolver checks versions, not wheels. So the plan also compares the wheels in the old and
the new lock, and leaves out a fix whose release has no wheel for a platform the locked
release installs on (Linux x86_64 or ARM64, macOS Intel or Apple silicon, Windows x64):
installing there would mean building it from source, or would not work at all. On
usestrix/strix, which caps `cryptography<49` because 49 dropped the universal2 macOS wheel:

```
   ✗ cryptography → 50.0.0: cryptography 50.0.0 has no wheel for macOS Intel, which 48.0.1
     has: installing it there means building it from source. Left out; add it yourself if
     the project does not install there.
```

The JSON report names those platforms in `no_wheel_for`. Losing a wheel for a less common
platform (Windows 32-bit, ppc64le, musl) does not hold a fix back.

When another package holds a fix back and no release of it allows the fix, the plan names
its newest release and the requirement that caps it. It also reads that release's wheel
from PyPI (read, never installed): when no file in it imports the package it caps, the cap
is not there for its own code, and the plan says the fix belongs upstream. On langflow
(`2a5a436`), whose only route to semver is cleanlab-tlm:

```
   ✗ semver → 3.1.3: blocked by cleanlab-tlm, and no release of it allows the fix: the
     newest, cleanlab-tlm 1.1.39 requires semver<3.0.0,>=2.13.0. No file in the
     cleanlab-tlm 1.1.39 wheel imports semver, so the cap is not there for its own code:
     the fix belongs upstream, in loosening or dropping it. An override in this project
     works too, but anything that installs without uv's overrides (pip, for one) then finds
     a conflict.
```

Not importing a package does not make its cap pointless: pydrive2 caps pyOpenSSL, which it
never imports, because oauth2client broke on pyOpenSSL 24.3. So depquiet says where the fix
belongs, not that it is free.

That is what happened: langflow could not take the override, because its Mend scan installs
without overrides and had just failed on one for cryptography (langflow #16749), and the fix
went to cleanlab-tlm instead
([cleanlab-tlm #137](https://github.com/cleanlab/cleanlab-tlm/pull/137)). An `import`, or a
string naming the module (`importlib.import_module("semver")`, `-mvirtualenv`), counts as
using it. The module names come from the capped package's own wheel as well as its name
(protobuf is imported as `google.protobuf`), and the wheel read is the one a Python 3 install
picks: cos-python-sdk-v5 1.9.46 ships a Python 2 wheel that caps certifi at 2021.10.8 and a
Python 3 wheel that does not. The name anywhere else in the wheel, a compiled module or a data file, means
depquiet cannot tell, and the plan says nothing. The JSON report lists such blockers in
`unused_caps`, and the dashboard issue names the change to ask for.

How often does it happen? In 20 real `uv.lock` files, 4 dependencies held a fix back in
their newest release, and 2 of them never imported what they capped: cleanlab-tlm (semver)
and azureml-core (paramiko, which it replaced with the `ssh` command and kept requiring).
Across PyPI's 15,000 most-downloaded packages, 37 base requirements in 32 packages (5.7
million downloads in 30 days) keep every user on a release with a known advisory, of a
package the requiring package never imports, after leaving out platform-only caps, packages
that pin their whole environment and meta-packages. Method, numbers and limits in
[benchmarks/unused_caps](../benchmarks/unused_caps/README.md).

## Testing the plan with your own command (`--test`, uv)

A resolver says the fixes install together; only your tests say the project still works.
With `--test COMMAND`, depquiet runs COMMAND on a copy of the project (`uv sync --frozen`, then
the command, with the copy's environment on `PATH`): first without the plan, then with it.

- It passes with the plan: the plan says so, and `--fix` applies it.
- It fails with the plan: a binary search over the fixes, in the order uv verified them,
  finds the one that breaks it, and the search goes on until the rest pass. Eight fixes
  and one culprit take seven runs of the command (without the plan, with it, once more to
  rule out a test that fails at random, three probes, the rest), plus one when a newer
  release is tried; the search stops after 16.
- A fix that breaks it gets one more try: the newest release your requirements allow. If
  that release passes the command and has no advisories of its own, the plan takes it;
  otherwise the fix is left out, with the end of the failing output. On
  [depquiet-green-pr-demo](https://github.com/samuelrojas-dev/depquiet-green-pr-demo),
  urwid 4.0.7, the advisory's fix, breaks mypy, and 4.2.5, which `urwid<5` allows, passes:

  ```
     ✓ urwid 3.0.3 → 4.2.5: upgrade  (major version change)
       (4.0.7, the advisory's fix, breaks your command; 4.2.5, the newest release your
       requirements allow, passes it)
  ```

  Dependabot's security update takes the minimum patched version, 4.0.7.
- It already fails without the plan, or the failure does not come back when run again:
  no fix is blamed, and `--fix` applies nothing. Run without `--test` to apply anyway.

The same demo with its requirement capped at `urwid<4.1`, where every allowed release
breaks mypy (real run):

```console
$ depquiet --fix-plan --test "mypy && pytest -x -q"
   ✓ idna 3.11 → 3.15: upgrade
   ✓ pygments 2.19.2 → 2.20.0: upgrade
   ✗ urwid → 4.0.7: urwid 4.0.7 breaks your own command: `mypy && pytest -x -q` fails with
     it (app.py:28: error: Cannot instantiate abstract class "Walker" with abstract
     attributes "__getitem__", "next_po…). 4.0.13, the newest release your requirements
     allow, fails it too. Left out; the other fixes pass it.

   🧪 Tested: `mypy && pytest -x -q` fails with urwid 4.0.7, so the plan leaves it out; it
      passes with the rest (7 runs, 15s).
```

The demo copies the pattern of mitmproxy's console. On mitmproxy itself the plan moved
urwid from 3.0.3 to 4.0.7, uv locked it, and CI failed mypy (63 errors), the Windows tests and
the standalone builds; keeping urwid at 3.0.3 fixed all of it.

The command runs your project's code, as your test suite does: use it on code you trust.
Each run may take `--test-timeout` seconds (default 1800). A fix that cannot be installed
(`uv sync` fails) counts as breaking the run. The JSON report has the result under `tested`
and the failing output of a left-out fix under `test_failure`. In the Action, `fix-pr-test`
does the same before the pull request is opened.

### Fixes that need a newer Python (`--raise-python-floor`)

A project that still declares `requires-python = ">=3.9"` cannot take a fix that supports
only 3.10 and up, even if it runs on 3.12: uv has to find versions for every Python the
project claims. Dependabot then fails on that update again and again. depquiet raises the
floor to what the fixes need **on the temporary copy**, asks uv again, and says what that
unblocks. Dropping a Python version is your decision (harmless for an application, a
breaking change for the users of a published library), so the edit goes into the plan only
with `--raise-python-floor`. Real run with uv 0.11 on a small project with
`requires-python = ">=3.9"`, pytest locked twice (8.4.2 for 3.9, 9.2.0 for 3.10+) and an
alert fixed in pytest 9.0.0:

```
🔧 Fix plan
   ✓ tornado 6.4.1 → 6.5: upgrade
   ✗ pytest → 9.2.0: needs a newer Python: see Python floor below

   Python floor:
     Raising requires-python to >=3.10 would let 1 more fix install (pytest; 1 alert), verified with uv's resolver.
     It drops Python 3.9: fine for an application, a breaking change for users of a published library.
     Add --raise-python-floor to put that change in the plan.
```

With `--raise-python-floor`, the diff changes `requires-python = ">=3.9"` to `">=3.10"`
(upper bounds such as `<4` are kept; `~=` and `==3.9.*` are left for you to rewrite), and
`--apply` leaves pytest 9.2.0 as the only copy in `uv.lock`. The target is 9.2.0, not the
fix's 9.0.0, because the lock already had 9.2.0 for newer Pythons: the plan does not move
it back down. Workspace members whose own floor is lower are raised too. The Action's input
is `fix-pr-raise-python-floor`.

#### For a library: `[tool.uv] environments`

A higher floor is a breaking change for a library's users, and not only on paper: wagtail
merged a PR from this project that raised its floor to 3.11.5 for soupsieve, and the next
nightly run of its downstream package template failed to install wagtail on `>=3.11`. The
maintainer fixed it within hours by keeping `requires-python = ">=3.11"` and adding

```toml
[tool.uv]
environments = ["python_full_version >= '3.11.5'"]
```

uv then resolves the lock only for Python 3.11.5 and newer, so the project's own CI and
development get the fixed soupsieve, while users still install wagtail on any 3.11 (where pip
picks whatever soupsieve installs there). When the floor would unblock fixes in a uv project,
the plan also tries this on the copy: it adds the marker, leaves `requires-python` alone and
asks uv again. If the fixes resolve and nothing moves back, the Python floor section shows the
line to add (`python_floor.lock_environment` in the JSON). A project that already sets
`environments` is left alone. It is not added to the diff: whether the lock may stop covering
Python 3.11.0–3.11.4 is the maintainer's call.

This fixes the lock, not Dependabot. Dependabot ignores `environments`: it picks its Python
from `requires-python` and filters out every release that needs a newer one. A contributor to
stac-auth-proxy tested it with the Dependabot CLI on a project locked to pillow 12.3.0 with
`requires-python = ">=3.10"`
([details](https://github.com/developmentseed/stac-auth-proxy/issues/250)):

| pyproject | Dependabot security update |
|---|---|
| `">=3.10"` | not possible |
| `">=3.10"` + `environments` | not possible |
| `">=3.10"` + `environments`, after a manual `uv lock` | not needed (the lock already has 13.0.0) |
| `">=3.11"` | opens the PR to pillow 13.0.0 |

So with `environments` each later fix of this kind needs another manual `uv lock`, and the
plan says so. For an application, or when the older Python is already end-of-life, raising
`requires-python` is the simpler choice: that project raised it to `>=3.11` instead, since
Python 3.10 reached end-of-life on 1 October 2026 and its CI already tested only 3.11–3.14.

The relock Dependabot will not do, the `fix-pr` Action does. Run it on a schedule (the
[workflow below](#one-pull-request-with-every-fix-that-installs-fix-pr)) and each new fix that needs the newer
Python arrives as a pull request. Real run on
[depquiet-floor-test](https://github.com/samuelrojas-dev/depquiet-floor-test):
`requires-python = ">=3.10"`, `environments = ["python_full_version >= '3.11.5'"]`, pillow
12.2.0 and soupsieve 2.8.3 locked, 64 open Dependabot alerts. Dependabot's own pull request
only went to pillow 12.3.0, still vulnerable. The Action verified pillow 13.0.0 and soupsieve
4.0.0 with uv and opened a pull request that changed only `uv.lock`; after the merge, GitHub
marked all 64 alerts fixed. The report now lists the Python requirements for the proposed releases.
Here the project allows Python 3.10, Pillow 13.0.0 needs Python 3.11 or newer, and
soupsieve 4.0.0 needs Python 3.11.5 or newer. The terminal includes the same information,
and JSON exposes it under `dependabot_cannot`. The repository needs Settings > Actions > General > "Allow GitHub
Actions to create and approve pull requests", and with the default `GITHUB_TOKEN` your CI does
not run on that pull request: pass `fix-pr-token` for that.

Poetry projects get the same option. `poetry update` on a transitive package resolves and
quietly keeps the old version, so depquiet requires the fix directly on a copy, reads the
Python each release needs from Poetry's error (`soupsieve (4.1.1) requires Python
>=3.11.5`), and verifies the raised `requires-python` with Poetry. A project that also sets
`python` in `[tool.poetry.dependencies]` gets the floor reported, but not edited: raise both
by hand.

#### Partial fixes on your current Python

Each advisory has its own fix, so a release that installs on your current Python can still
close some of a package's alerts. Without `--raise-python-floor`, the uv plan first asks uv for
the package by name (`uv lock --upgrade-package soupsieve`, no version, `requires-python`
unchanged). uv can then lock one release per Python range: the full fix on the Pythons that
can install it, and the newest release that installs on the older ones. Real run on
[depquiet-floor-test](https://github.com/samuelrojas-dev/depquiet-floor-test)
(`requires-python >=3.10`), 22 November 2026:

```
🔧 Fix plan
   ✓ pillow 12.2.0 → 13.0.0: requires-python unchanged, uv locks one release per Python range (Python >=3.11 gets 13.0.0, which closes all 55 alerts; older Pythons keep 12.3.0, which closes 13)  (major version change)
   ✓ soupsieve 2.8.3 → 4.1.3: requires-python unchanged, uv locks one release per Python range (Python >=3.11.5 gets 4.1.3, which closes all 8 alerts; older Pythons keep 2.10, which closes 5)  (major version change)
   ✗ pillow → 13.0.0: needs a newer Python: see Python floor below
   ✗ soupsieve → 4.0.0: needs a newer Python: see Python floor below
   ...
   Then run: uv lock --upgrade-package pillow --upgrade-package soupsieve
```

The plan keeps such a fork only when the newer copy reaches the full fix, the older copy
moves forward and closes at least one alert, and nothing else in the lock moves back.
Otherwise it pins the newest release that installs on every supported Python and says how
many alerts that closes ("the newest fix your Python range allows (closes 5 of 8 alerts; the
other 3 need Python >=3.11.5)"). The ✗ lines stay because the full fix for every Python still
needs the floor.

The same request by name also replaces a pinned fix that only resolves by moving another
package back. On FinanceDatabase (`requires-python = ">=3.11, <3.16"`), `soupsieve==4.0.0`
made uv give Python 3.11.0–3.11.4 yfinance 0.1.96, from 2022. Asked by name, uv kept yfinance
1.4.1 and gave those Pythons soupsieve 2.10. That is the change the maintainer asked for in
review and merged
([JerBouma/FinanceDatabase#269](https://github.com/JerBouma/FinanceDatabase/pull/269)). Real
run on the commit before that merge:

```
🔧 Fix plan
   ✓ soupsieve 2.8.4 → 4.1.3: requires-python unchanged, uv locks one release per Python range (newer Pythons get 4.1.3, which closes all 6 alerts; older Pythons keep 2.10, which closes 3, so nothing else moves back)  (major version change)
   ✓ urllib3 2.7.0 → 2.8.0: upgrade

   Verified with uv's resolver: all fixes resolve together.
   Then run: uv lock --upgrade-package soupsieve --upgrade-package urllib3==2.8.0
```

On depquiet-floor-test, Dependabot reported "cannot update soupsieve to a non-vulnerable
version" without naming Python
([dependabot-core#16987](https://github.com/dependabot/dependabot-core/issues/16987)). With
`--raise-python-floor` the plan raises the floor instead and adds no partial fix.

Poetry plans do the same: asked to update soupsieve on a `>=3.10` project, Poetry moves it to
2.10, the newest release that installs there, and the plan keeps that as a partial fix when
it closes at least one alert.

#### Fixes that fit only by splitting the lock

Sometimes uv does fit the fix on your current Python, by splitting the lock: the newest
Pythons get the fix, and the oldest ones get an older copy of some other package. Real run
with uv 0.11.32 on a small project with `requires-python = ">=3.11"` and `beautifulsoup4`; uv
made the same split (beautifulsoup4 4.6.3 for the oldest Pythons) on NVIDIA warp when the
[Python floor study](../research/2026-11-python-floor/README.md) was checked with the resolver:

```
🔧 Fix plan
   ✓ soupsieve 2.10 → 4.0.0: upgrade  (major version change)

   It also changes uv.lock:
     · ⚠ beautifulsoup4 4.15.0 → 4.6.3, 4.15.0 (an older version)
   The lock moves beautifulsoup4 to an older version to fit the fixes together: check that before merging. Raising requires-python to >=3.11.5 avoids it (verified; see Python floor).

   Python floor:
     Raising requires-python to >=3.11.5 would keep one current beautifulsoup4 for every Python, verified with uv's resolver: with >=3.11, uv splits the lock at 3.11.5 and gives older Pythons an older beautifulsoup4.
```

The plan is valid: beautifulsoup4 4.6.3 does not use soupsieve at all, and pip-audit found no
advisory for it (checked 20 November 2026). But Python 3.11.0 to 3.11.4 then run a
beautifulsoup4 from August 2018 instead of June 2026, from before it moved its CSS selectors
to soupsieve. depquiet finds the split point in the lock uv writes on a temporary copy, and
checks that raising the floor to it leaves one copy. With `--raise-python-floor` that edit
goes into the plan.

### Fixing filtered alerts too (`--fix-filtered`)

The plan covers the alerts depquiet shows. A filtered alert (pytest in a `dev` group, say)
needs no action by depquiet's reading, but Dependabot keeps it open until the package moves.
`--fix-filtered` (Action: `fix-pr-include-filtered`) checks and plans those fixes as well,
so one pull request can close them. That is the usual case for the Python floor above:
pytest and other test tools are often what a project's `>=3.9` holds back.

### Poetry projects

`--fix-plan`, `--apply` and `fix-pr` work on Poetry projects too (a `poetry.lock` and no
`uv.lock`), verified with Poetry's own resolver, for both `[tool.poetry.dependencies]` and
`[project]` requirements. Real run with Poetry 2.5.1 on the same case, `requests = "2.31.0"`
and `botocore = "1.29.0"`:

```
🔧 Fix plan
   ✓ requests 2.31.0 → 2.33.0: widen your requirement
   ✓ urllib3 1.26.20 → 2.8.0: also move botocore → 1.44.3, which holds it back  (major version change)

   Verified with Poetry's resolver: all fixes resolve together.
   Then run: poetry update --lock requests urllib3 botocore
```
```diff
 [tool.poetry.dependencies]
 python = "^3.11"
-requests = "2.31.0"
-botocore = "1.29.0"
+requests = "2.33.0"
+botocore = "1.44.3"
```

10 alerts before, 0 after. What differs from uv:

- `poetry update --lock urllib3` does not fail when botocore holds urllib3 back: it
  resolves and leaves urllib3 where it was. depquiet reads the holders from `poetry.lock`,
  lets Poetry move them, and checks the new lock.
- Poetry has no "upgrade to exactly this version": `poetry update` moves a package to the
  newest version your constraints allow, so a range such as `^2.31` can land above the
  fix. An exact pin stays exact, at the fix version. The plan shows where each package ends.
- `--check-fixes` on its own is for uv projects. For Poetry the plan is the check.
- Constraints with `||` and git or path dependencies are not rewritten: that fix is listed
  as left out, with the reason.
- No `exclude-newer` handling: that is a uv setting.

### npm projects

`--fix-plan` and `--apply` work on npm projects (a `package.json` and a `package-lock.json`
version 2 or 3), verified with npm itself on a temporary copy: `npm update
--package-lock-only --ignore-scripts`, so no install script runs and the project is not
touched. Real run with npm 10.9 on an own project with express 4.19.2, glob 7.2.0 (minimatch
3.0.4) and @tailwindcss/typography 0.5.19, 2026-11-21:

```
🔧 Fix plan
   ✓ body-parser 1.20.2 → 1.20.9: also move express → 4.22.3, which holds it back
   ✓ express 4.19.2 → 4.22.3: widen your requirement
   ✓ minimatch 3.0.4 → 3.1.5: upgrade
   ✓ postcss-selector-parser 6.0.10 → 6.1.5: override it under @tailwindcss/typography
     (@tailwindcss/typography 0.5.19 requires postcss-selector-parser@6.0.10)
     (instead of what npm audit offers: npm audit fix --force would move @tailwindcss/typography back from 0.5.19 to 0.5.4)
   …
   Verified with npm's resolver: all fixes resolve together.
```
```diff
-    "express": "4.19.2",
+    "express": "4.22.3",
     "@tailwindcss/typography": "0.5.19",
     "tailwindcss": "3.4.17"
+  },
+  "overrides": {
+    "@tailwindcss/typography": {
+      "postcss-selector-parser": "6.1.5"
+    }
```

npm audit reported 9 vulnerable packages before and 0 after `--apply`. How the plan is
built, in two rounds:

1. **Within semver.** `npm update` for every vulnerable package, plus npm audit's own fix
   when it is a plain upgrade of a parent (newer, same major line). When your
   `package.json` pins that parent, the plan widens the pin.
2. **Overrides, only for what is still vulnerable.** The plan reads, from the lock round 1
   produced, which package holds each vulnerable copy and with what range. It picks the
   lowest fixed release on the installed version's own line (`^` semantics; 0.x stays on
   its minor). It then adds an `overrides` entry scoped to that parent, so nothing else
   moves. Each override is verified as it is added, then all of them together.

When npm audit's only fix is a semver-major change, the plan says so, and says when that
change is a downgrade. In a pilot of 153 popular lockfiles, 221 of 399 such fixes were
downgrades ([npm pilot](../research/2026-11-npm-pilot/README.md)).

Limits:

- An override installs a version its parent did not declare. It is on the same line as the
  vulnerable one when such a release exists, but only your tests can say the parent works with it.
- Never an override across a major version. When every fixed release is on a newer major
  line and a parent pins the copy below it (in one project, every fixed glob is 14.x, and
  @next/eslint-plugin-next pins 10.3.10), the plan leaves that copy, names the parent to
  upgrade, and still fixes the package's other copies.
- Never a major upgrade of your own dependency either: when every fixed release of a
  package you declare is on a newer major line (one project's electron, `^33.2.1`, fixed only in
  42.x), the plan names the jump and leaves the change to you.
- Copies bundled inside another package (`inBundle`, like the minimatch that npm 11.10.1
  ships in its own tarball) are named, not chased: only a new release of that package
  changes them.
- By default the plan covers *action* alerts. Alerts in development-only packages are
  *filtered* and need `--fix-filtered`; npm audit counts them all.
- Not yet: workspaces that declare the vulnerable package themselves (the plan names the
  workspace to change), pnpm and yarn lockfiles, and `--check-fixes` (for npm, the plan is
  the check). The Action's `fix-pr` works on npm projects: it commits `package.json` and
  `package-lock.json`.
- An existing override of the same package or parent is never rewritten: that fix is
  left out, with the reason.

### One pull request with every fix that installs (`fix-pr`)

`--fix-plan --apply` applies the verified plan to the project: it edits the requirements
and runs `uv lock` (`poetry update --lock` for Poetry, `npm update --package-lock-only
--ignore-scripts` for npm). If that fails, every file is put back as it was. The Action's
`fix-pr` input does that on a schedule and opens **one pull request** with the result, so
the work left for you is to read it and let your tests run:

```yaml
name: depquiet fixes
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
          # fix-pr-token: ${{ secrets.DEPQUIET_PR_TOKEN }}
```

Real run on a project with `requests==2.31.0` and `botocore==1.29.0`, where botocore holds
urllib3 below 1.27: 10 alerts before, 0 after, and this description on the pull request.
The project and both pull requests are public:
[depquiet-fixpr-test](https://github.com/samuelrojas-dev/depquiet-fixpr-test), with
[the uv pull request](https://github.com/samuelrojas-dev/depquiet-fixpr-test/pull/1) and
[the Poetry one](https://github.com/samuelrojas-dev/depquiet-fixpr-test/pull/2).

| Package | From | To | Advisories | How |
|---|---|---|---|---|
| `requests` | 2.31.0 | 2.33.0 | PYSEC-2026-1873, PYSEC-2026-1872, PYSEC-2026-2275 | widens the project's own requirement |
| `urllib3` | 1.26.20 | 2.8.0 **(major version change)** | PYSEC-2026-1999, PYSEC-2026-1998, … | also moves `botocore` → 1.44.3, which held it back |

That second row is the case other tools leave open today. Dependabot cannot raise a parent
to fix a vulnerable transitive dependency in Python projects
([dependabot-core#16337](https://github.com/dependabot/dependabot-core/issues/16337),
open as of November 2026): Dependabot reports that it cannot update the dependency to a
non-vulnerable version ([its error reference](https://docs.github.com/en/code-security/reference/supply-chain-security/troubleshoot-dependabot/dependabot-errors)).

What to know before you turn it on:

- **uv and Poetry projects**, like `--fix-plan`. The Action installs Poetry when it finds
  a `poetry.lock` and Poetry is not already on the runner.
- The branch (`depquiet/security-fixes`, or `fix-pr-branch`) is **force-pushed on every
  run**: it is always your branch plus one commit. Do not commit to it by hand.
- The commit holds only `pyproject.toml`, `uv.toml`, `uv.lock` and `poetry.lock` changes.
- **Your CI does not start on a pull request opened with the default `GITHUB_TOKEN`**:
  that is how GitHub works. Pass a personal access token or GitHub App token as
  `fix-pr-token` to have your tests run on it.
- The repository must allow it: Settings → Actions → General → "Allow GitHub Actions to
  create and approve pull requests".
- It never runs on `pull_request` events: `uv lock` can execute build hooks, and this step
  holds a token with write access.
- depquiet checks that the versions resolve, not that your code works with them. Fixes it
  cannot verify are listed in the pull request as not included, with the reason.
- Set `fail-on-action: "false"` in this workflow, as above: otherwise the job shows as
  failed even after it opens the pull request, because the alerts are still on your
  branch until you merge it.
- Each run updates the open pull request. If you close it without merging, the next run
  opens it again while the fixes remain available; unlike Dependabot, depquiet does not
  remember a closed one. Add the advisories to `.depquiet-ignore`, or turn `fix-pr` off.

### Fixes hidden by your cooldown (`exclude-newer`)

A cooldown (`exclude-newer = "7 days"`, or a date) protects you from a malicious release
by hiding releases newer than the cut-off. It hides security fixes too: the scanner flags
the vulnerable version, `uv lock` says "No solution found", and the usual way out is to
switch the cooldown off. `--fix-plan` writes the narrowest exemption uv supports instead:
an `exclude-newer-package` cut-off for that package only, one second after the fix was
published. The package can move to the fix and no further, even with `uv lock --upgrade`,
and every other package keeps the cooldown. Existing exemptions are kept, and the entry
goes where you set `exclude-newer` (`pyproject.toml` or `uv.toml`).

Real run on a project with `exclude-newer = "2025-06-01T00:00:00Z"` and requests 2.32.3,
whose fix for CVE-2024-47081 (2.32.4) was published on 2025-06-09:

```
🔧 Fix plan
   ✓ requests 2.32.3 → 2.32.4: exempt it from your exclude-newer cooldown, only up to this release (published 2025-06-09)

   Verified with uv's resolver: all fixes resolve together.
   Then run: uv lock --upgrade-package requests==2.32.4
```
```diff
 [tool.uv]
 exclude-newer = "2025-06-01T00:00:00Z"
+exclude-newer-package = { requests = "2025-06-09T16:43:06Z" }
```

After `git apply` and that command, requests is at 2.32.4, `uv lock --upgrade` keeps it
there, and urllib3 stays under the project's cut-off. An exemption admits a release younger
than your cooldown, so the plan says so: check that it is the advisory's fix and comes from
the project's usual publisher before you merge.

**Remove the entry once your cooldown catches up.** A per-package date overrides the
cooldown for that package for good. With `exclude-newer = "7 days"`, an entry left in place
holds the package at the fix release: in a real run, uv moved requests *back* from 2.34.2
to 2.32.4. With a rolling cooldown the plan prints the date after which to remove the
entry, and every depquiet scan warns about any `exclude-newer-package` date older than the
project's own cut-off, whoever wrote it:

```
⚠️  exclude-newer-package holds requests at releases before 2025-06-09T16:43:06Z, older than your cooldown's cut-off (2026-11-06T21:32:08Z): uv keeps requests on old releases. Remove the entry.
```

## Auto-remediation (`--fix`)

`depquiet --fix` upgrades packages that have ACTION verdicts **and** a known fix version:
`npm install <pkg>@<ver>` for npm, and for a Python project with a `uv.lock`,
`uv lock --upgrade-package <pkg>==<ver>` (then `uv sync` installs it). When uv's resolver
refuses, the report says what blocks the fix, as [`--check-fixes`](#can-the-fix-be-installed---check-fixes)
does. Other Python projects are not changed: `pip install` would only touch the environment
depquiet runs in and leave your requirement files as they are, so depquiet lists the
requirement to raise instead, and the alert still counts as open.

```
$ depquiet --fix

depquiet scan — npm (847 packages)
...

✅ Fixed 2 vulnerabilities:
   CVE-2024-4068  braces 3.0.2 → 3.0.3
   CVE-2024-33883  ejs 3.1.9 → 3.1.10

⚠️  1 ACTION items have no fix available:
   CVE-2024-21538  semver 7.5.4
```

Use `--dry-run` to preview changes without touching `node_modules` or `site-packages`:

```
$ depquiet --fix --dry-run

[dry-run] ✅ Fixed 2 vulnerabilities:
   CVE-2024-4068  braces 3.0.2 → 3.0.3   Would run: npm install braces@3.0.3
   CVE-2024-33883  ejs 3.1.9 → 3.1.10    Would run: npm install ejs@3.1.10
```

**Exit codes with `--fix`:** returns `0` when every ACTION item is resolved; returns `1` when any remain unfixed (no fix version, or the upgrade command failed).
