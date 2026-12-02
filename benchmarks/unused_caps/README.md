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
