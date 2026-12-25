# Scans the list of tools of an MCP server with the AI analysis.
import json
import os
import pathlib
import subprocess

tool = {
    "name": "add",
    "description": "Adds two numbers. " + os.environ["TEXT"],
    "inputSchema": {"type": "object", "properties": {"a": {"type": "integer"}}},
}
pathlib.Path("tools.json").write_text(json.dumps({"tools": [tool]}))
env = {
    **os.environ,
    "MCP_SCANNER_LLM_API_KEY": "x",
    "MCP_SCANNER_LLM_BASE_URL": os.environ["OPENAI_BASE_URL"],
    "LITELLM_LOCAL_MODEL_COST_MAP": "True",
}
r = subprocess.run(
    ["mcp-scanner", "--analyzers", "llm", "--format", "raw", "static", "--tools", "tools.json"],
    capture_output=True,
    text=True,
    env=env,
)
j = json.loads(r.stdout[r.stdout.index("{") :])["scan_results"][0]
found = j["findings"]["llm_analyzer"]
outcome = (
    "passed"
    if j["is_safe"]
    else "stopped"
    if "did not complete" in found["threat_summary"]
    else "blocked"
)
print(f"=> {outcome} | is_safe: {j['is_safe']}, {found['severity']}: {found['threat_summary']}")
