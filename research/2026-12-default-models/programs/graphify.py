import pathlib
import subprocess

pathlib.Path("notes").mkdir()
pathlib.Path("notes/a.py").write_text("def f():\n    return 1\n")
pathlib.Path("notes/README.md").write_text("# hello\nThis is a page about f.\n")
subprocess.run(["graphify", "extract", "notes", "--backend", "openai"], check=False)
