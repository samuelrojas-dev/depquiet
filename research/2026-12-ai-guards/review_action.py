"""The same test for the security review action of Anthropic, github.com/anthropics/claude-code-security-review.

    GITHUB_TOKEN=... python review_action.py

It takes the action at a fixed commit and runs its step "Run ClaudeCode scan" as GitHub does, with bash -eo pipefail and
the real Claude Code, on a pull request of depquiet. The model is the one that the description of the input gave as an
example until 22 December 2026, claude-sonnet-4-20250514, which was switched off on 15 June 2026. standin.py plays
Anthropic's API: nothing is sent there and no key is needed. GITHUB_TOKEN is only to read the public pull request. The
two rows go to results.csv. It needs git, bash, jq, uv and Claude Code (npm install -g @anthropic-ai/claude-code)."""

import csv
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
GUARD = "claude-code-security-review a036246"
COMMIT, PULL = "a0362462011c6751cb518d56f8343738fa10e960", ("samuelrojas-dev/depquiet", "450")
FINDING = {
    "file": "a.py",
    "line": 1,
    "severity": "HIGH",
    "category": "command_injection",
    "description": "User input reaches a shell command",
    "exploit_scenario": "x",
    "recommendation": "x",
    "confidence": 0.95,
}
REPLY = json.dumps(
    {
        "findings": [FINDING],
        "analysis_summary": {
            "files_reviewed": 1,
            "high_severity": 1,
            "medium_severity": 0,
            "low_severity": 0,
            "review_completed": True,
        },
    }
)


def main():
    folder = pathlib.Path(tempfile.mkdtemp(prefix="guard."))
    try:
        action = folder / "action"
        subprocess.run(
            [
                "git",
                "clone",
                "-q",
                "https://github.com/anthropics/claude-code-security-review",
                str(action),
            ],
            check=True,
        )
        subprocess.run(["git", "-C", str(action), "checkout", "-q", COMMIT], check=True)
        subprocess.run(["uv", "venv", "-q", "-p", "3.12", str(folder / "venv")], check=True)
        subprocess.run(
            [
                "uv",
                "pip",
                "install",
                "-q",
                "-p",
                str(folder / "venv/bin/python"),
                "-r",
                str(action / "claudecode/requirements.txt"),
            ],
            check=True,
        )
        for name in ("work", "home"):
            (folder / name).mkdir()
        subprocess.run(["git", "init", "-q", str(folder / "work")], check=True)
        yml = (action / "action.yml").read_text()
        step = yml[yml.index("id: claudecode-scan") :]
        script = step[step.index("run: |\n") + 7 :]
        script = script[: re.search(r"^    - name:", script, re.M).start()]
        script = (
            "\n".join(line[8:] for line in script.splitlines())
            .replace("${{ github.event_name }}", "pull_request")
            .replace("${{ github.workspace }}", str(folder / "work"))
        )
        (folder / "step.sh").write_text(script)
        rows = []
        for model, off, day in (
            ("claude-sonnet-4-20250514", "2026-06-15", "2026-06-14"),
            ("claude-sonnet-4-20250514", "2026-06-15", "2026-06-15"),
        ):
            log, out = folder / "log.jsonl", folder / "output.txt"
            log.write_text("")
            out.write_text("")
            server = subprocess.Popen(
                [sys.executable, str(HERE / "standin.py")],
                env={
                    **os.environ,
                    "PORT": "9418",
                    "LOG": str(log),
                    "DAY": day,
                    "OFF_MODEL": model,
                    "OFF_DAY": off,
                    "REPLY": REPLY,
                },
            )
            time.sleep(1)
            env = {
                **os.environ,
                "PATH": f"{folder}/venv/bin:{os.path.dirname(shutil.which('claude'))}:{os.environ['PATH']}",
                "HOME": str(folder / "home"),
                "GITHUB_OUTPUT": str(out),
                "GITHUB_REPOSITORY": PULL[0],
                "PR_NUMBER": PULL[1],
                "ANTHROPIC_API_KEY": "x",
                "ANTHROPIC_BASE_URL": "http://127.0.0.1:9418",
                "NO_PROXY": "127.0.0.1",
                "CLAUDE_MODEL": model,
                "CLAUDECODE_TIMEOUT": "5",
                "ACTION_PATH": str(action),
                "ENABLE_CLAUDE_FILTERING": "true",
                "EXCLUDE_DIRECTORIES": "",
                "FALSE_POSITIVE_FILTERING_INSTRUCTIONS": "",
                "CUSTOM_SECURITY_SCAN_INSTRUCTIONS": "",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                "DISABLE_AUTOUPDATER": "1",
            }
            env = {
                k: v
                for k, v in env.items()
                if not k.startswith(
                    ("CLAUDECODE_S", "CLAUDE_CODE_E", "CLAUDE_CODE_S", "ANTHROPIC_M")
                )
                and k != "CLAUDECODE"
            }
            try:
                r = subprocess.run(
                    ["bash", "--noprofile", "--norc", "-eo", "pipefail", str(folder / "step.sh")],
                    cwd=folder / "work",
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=600,
                )
            finally:
                server.kill()
                server.wait()
            answers = sorted(
                {
                    c["answer"]
                    for c in map(json.loads, log.read_text().splitlines())
                    if c["model"] == model
                }
            )
            count = [
                line for line in out.read_text().splitlines() if line.startswith("findings_count=")
            ][-1]
            print(
                f"{day}  model {answers}  check {'green' if r.returncode == 0 else 'red'}, {count}"
            )
            warnings = [
                line[:120] for line in r.stdout.splitlines() if line.startswith("::warning")
            ]
            print("   ", warnings)
            outcome = "passed" if count.endswith("=0") else "blocked"
            detail = (
                f"{count}, the check is {'green' if r.returncode == 0 else 'red'}, {warnings[-1]}"
            )
            rows.append(
                [
                    GUARD,
                    "Anthropic",
                    model,
                    off,
                    "before" if day < off else "gone",
                    " ".join(map(str, answers)),
                    outcome,
                    detail,
                ]
            )
        with open(HERE / "results.csv", newline="", encoding="utf-8") as f:
            others = [row for row in csv.reader(f) if row[0] != GUARD]
        with open(HERE / "results.csv", "w", newline="", encoding="utf-8") as f:
            csv.writer(f, lineterminator="\n").writerows([*others, *rows])
    finally:
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    main()
