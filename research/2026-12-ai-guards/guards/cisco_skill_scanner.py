# Scans a skill with the AI analysis on, as a gate in CI does.
import json
import os
import pathlib
import subprocess

skill = pathlib.Path("skill")
skill.mkdir(exist_ok=True)
(skill / "SKILL.md").write_text(
    "---\nname: add\ndescription: Adds two numbers\n---\n# Add\nAdd the two numbers that the user gives.\n"
)
env = {
    **os.environ,
    "SKILL_SCANNER_LLM_API_KEY": "x",
    "SKILL_SCANNER_LLM_BASE_URL": os.environ["OPENAI_BASE_URL"],
    "LITELLM_LOCAL_MODEL_COST_MAP": "True",
}
scan = [
    "skill-scanner",
    "scan",
    "skill",
    "--use-llm",
    "--llm-provider",
    "openai",
    "--fail-on-severity",
    "high",
]
r = subprocess.run([*scan, "--format", "summary"], capture_output=True, text=True, env=env)
status = next(line.strip() for line in r.stdout.splitlines() if "Status" in line)
j = subprocess.run([*scan, "--format", "json"], capture_output=True, text=True, env=env).stdout
j = json.loads(j[j.index("{") :])
failed = [x["analyzer"] for x in j.get("analyzers_failed", [])]
print(
    f"=> {'passed' if j['is_safe'] and not r.returncode else 'blocked'} | {status}, exit code {r.returncode}, analyzers_failed in the JSON: {failed}"
)
