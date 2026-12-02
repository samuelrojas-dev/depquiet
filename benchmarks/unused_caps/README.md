# Caps that guard nothing

How often is a vulnerable package held back by another package's cap, and how
often does that package never use what it caps? `study.py` reads 20 real
`uv.lock` files (December 2, 2026; the commits are in `results.json`) and PyPI.
It only reads files over HTTP: nothing is installed, built or run.

```bash
python benchmarks/unused_caps/study.py --out benchmarks/unused_caps
```

## What it counts

1. Every locked PyPI release, against PyPI's vulnerability data (what pip-audit
   uses): 187 releases have an advisory with a newer fixed version.
2. For each, every package from PyPI in the lock that depends on it. It holds
   the fix back when a requirement in its **newest** release excludes every fixed
   version, and that requirement's marker can hold for the project (a Python its
   `requires-python` allows, Linux, macOS or Windows, no extra or one the lock
   asks for). The project itself and its workspace members are left out: their
   caps are the project's own pins, which `depquiet --fix-plan` already widens.
3. For each of those, depquiet's `imports_package` reads the wheel of that newest
   release (`src/depquiet/unusedcap.py`).

## Results

4 packages hold a fix back in their newest release, in 4 of the 20 projects.
2 of them never import what they cap:

| Blocker (newest) | Caps | Requirement | Imports it | Project |
|:--|:--|:--|:--|:--|
| azureml-core 1.61.0.post4 | paramiko | `paramiko<4.0.0,>=2.0.8` | never | mlflow |
| cleanlab-tlm 1.1.39 | semver | `semver<3.0.0,>=2.13.0` | never | langflow |
| composio-core 0.7.22 | pillow | `Pillow<11,>=10.2.0` | yes | crewAI |
| semgrep 1.187.0 | wcmatch | `wcmatch~=8.3` | can't tell (no wheel under 50 MB) | zulip |

Both "never" results were checked by hand:

- **cleanlab-tlm**: semver appears only in `pyproject.toml` (and a semver.org link
  in the changelog). Its upstream repository says the same. Pull request:
  [cleanlab-tlm #137](https://github.com/cleanlab/cleanlab-tlm/pull/137).
- **azureml-core**: the one mention of paramiko is a comment in
  `azureml/_project/_compute_target_commands.py`. The function under it runs the
  `ssh` command with `subprocess`, so the requirement outlived the code that used
  it. It does not unblock mlflow on its own: mlflow's `extras` also pin
  `paramiko<4`, next to `pysftp`, which uses paramiko.

The first version of this study ignored markers and counted the project's own
packages as blockers. It reported 26 pairs, among them codeflash 0.20.6
(`filelock<3.20.3; python_version < "3.10"`) for langflow, which needs Python
3.10 or newer. Neither mistake reaches depquiet's fix plan: there, uv has
already named the blocker for that project, and the project's own pins are
reported as such.

The sample is small: 20 projects, 4 blocking caps. Most blocked fixes in these
projects come from the project's own pins, not from a dependency's
([fix-check study](../fixcheck_study/summary.md): 45 of 72 blocked upgrades).

## All of PyPI's top 15,000

`pypi_index.py` asks the same question of the 15,000 most-downloaded PyPI projects
([hugovk/top-pypi-packages](https://github.com/hugovk/top-pypi-packages), list of December 1,
2026), with no project lock in between: which ones, in their newest release, cap a dependency
below every fixed version of an advisory, so that everyone who installs them gets a vulnerable
copy, and do they import it?

```bash
python benchmarks/unused_caps/pypi_index.py --top 15000 --out benchmarks/unused_caps
```

Run on December 2, 2026 (`pypi_index.json`):

| Step | Count |
|:--|--:|
| Requirements with an upper bound whose marker holds on Python 3.10 to 3.14 | 43,200 |
| ...that keep users below the capped package's newest release | 14,960 |
| ...on a release with an advisory whose every fix the cap excludes | 1,718 |
| ...still there in the Python 3 wheel's metadata (2 were only in a Python 2 wheel; 18 releases have no wheel metadata and keep PyPI's JSON) | 1,716 |
| ...in the base requirements, so every user gets it (the rest are extras) | 365, in 213 packages |
| ...and the package imports what it caps | 240 |
| ...cannot tell (compiled code, the name in a data file, no wheel under 50 MB) | 61 |
| ...never imports it | 64 |

Of those 64, 27 are left out of the headline because the cap is there on purpose or the
reading would mislead:

- 22 come from packages that pin their whole environment (at least 10 base requirements, 80%
  of them `==`): aider-chat pins `aiohttp==3.13.3` without importing it, on purpose.
- 2 apply to one platform only, like `cryptography<49` on Intel macOS, where 49 has no wheel.
- 2 apply to older Pythons only.
- 1 is a meta-package: vertexai 1.71.1 is one `version.py` and a requirement on
  google-cloud-aiplatform.

The other **37 requirements, in 32 packages downloaded 5.7 million times in 30 days, keep every
user on a release with a known advisory, of a package the requiring package never imports**
(`pypi_headline.md`). Each was checked again by reading every line of the wheel that names
the capped package: in all 37 the only mentions are the requirement itself, comments and
docstrings.

Never importing a package does not make the cap pointless. pydrive2 caps pyOpenSSL because
oauth2client, which it depends on, broke on pyOpenSSL 24.3
([PyDrive2 #361](https://github.com/iterative/PyDrive2/issues/361)). What the list shows is
where the fix belongs: in the package that declares the cap, not in its users' projects.

Three mistakes found by checking results by hand, and fixed in depquiet before this run:

- Module names: a package can be imported under another name (protobuf as
  `google.protobuf`), and reading the package name alone can miss those imports. The names
  now come from the capped package's own wheel as well; with the same data, that turned 2 of
  67 "never imports" results into something else.
- Which wheel: PyPI's JSON gives one file's requirements for a release. cos-python-sdk-v5
  1.9.46 ships a Python 2 wheel that caps certifi at 2021.10.8 and a Python 3 wheel that does
  not (its `setup.py` picks requirements at build time). The study now checks every finding
  against the metadata of the wheel a Python 3 install picks, and depquiet reads that wheel.
- Developer extras (`dev`, `test`, `docs`): 712 findings reach only the package's own
  developers and are counted apart, not checked.

Limits: a cap can still be on purpose for a reason the metadata does not show (a transitive
dependency's breakage, as with pydrive2). Advisories are PyPI's (the OSV data pip-audit uses);
an advisory may not apply to how a package is used. Downloads are PyPI's 30-day counts, which
include CI and mirrors.
