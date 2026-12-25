import os
import subprocess

del os.environ["OPENAI_API_KEY"], os.environ["GEMINI_API_KEY"], os.environ["GOOGLE_API_KEY"]
options = "--message hi --yes-always --no-git --no-check-update --no-show-model-warnings --no-stream --no-pretty --no-analytics"
subprocess.run(["aider", *options.split()], check=False, timeout=120)
