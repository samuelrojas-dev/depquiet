4 blocker/package pairs hold a fix back in the blocker's newest release: 2 never import the package, 1 do, 1 could not be told.

| Blocker (newest) | Caps | Requirement | Advisories | Imports it | Projects |
|:--|:--|:--|--:|:--|:--|
| azureml-core 1.61.0.post4 | paramiko | `paramiko<4.0.0,>=2.0.8` | 1 | never | mlflow/mlflow |
| cleanlab-tlm 1.1.39 | semver | `semver<3.0.0,>=2.13.0` | 1 | never | langflow-ai/langflow |
| composio-core 0.7.22 | pillow | `Pillow<11,>=10.2.0` | 58 | yes | crewAIInc/crewAI |
| semgrep 1.187.0 | wcmatch | `wcmatch~=8.3` | 1 | unknown | zulip/zulip |
