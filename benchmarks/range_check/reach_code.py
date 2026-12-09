"""Of the repositories that lock a left-out transformers release, how many can reach the bug.

GHSA-x9r9-c232-4q39: `GenerationMixin.load_custom_generate()` writes the Hub repository's
`custom_generate/generate.py` to the module cache before it checks `trust_remote_code`. The
only call that reaches it without the user's consent is `generate(custom_generate="org/repo")`
with a string: loading a model with `trust_remote_code=True` also calls it, but then the user
has already agreed to run that repository's code, and the deprecated generation modes that
route to a Hub repository refuse to load it without `trust_remote_code=True`.

Each repository found by `reach.py` is read at its default branch (a shallow clone of only its
Python files, notebooks and the lockfile that matched) and counted at four levels:

1. the lockfile still pins an affected release at the default branch
2. Python code or a notebook imports transformers
3. it calls `.generate(` (a broad proxy: other libraries have a `generate` too)
4. it passes `custom_generate` to a call or puts it in a dict (the path above; whether the
   value can come from someone else is for a person to read). Comments and copies of
   transformers itself (a committed virtualenv, a vendored package) are not counted

Repositories that cannot be cloned are counted apart. Matches stay in the local output and are
not published: the study reports counts only.

Usage: python reach_code.py found.json out_dir [--threads N]
"""

import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

AFFECTED = {
    "5.9.0", "5.10.1", "5.10.2", "5.11.0", "5.12.0", "5.12.1", "5.13.0", "5.13.1",
    "5.14.0", "5.14.1", "5.15.0", "5.15.1", "5.16.0", "5.16.1",
}  # fmt: skip
IMPORT = re.compile(r"^\s*(?:from\s+transformers[\s.]|import\s+transformers\b)", re.M)
IMPORT_NB = re.compile(r"(?:from transformers[ .]|import transformers\b)")
GENERATE = re.compile(r"\.generate\s*\(")
CUSTOM = re.compile(r"""["']?\bcustom_generate["']?\s*[=:]""")
# A copy of transformers itself (a committed virtualenv, a vendored package) is not a caller.
LIBRARY_COPY = re.compile(
    r"(?:^|/)(?:site-packages|dist-packages)/|(?:^|/)transformers/(?:generation|models)/"
)
MAX_FILE = 5 * 1024 * 1024


def git(args: list[str], cwd: Path | None = None, timeout: int = 300) -> bool:
    try:
        p = subprocess.run(
            ["git", *args], cwd=cwd, capture_output=True, timeout=timeout,
            env={"GIT_TERMINAL_PROMPT": "0", "PATH": "/usr/bin:/bin:/usr/local/bin"},
        )  # fmt: skip
        return p.returncode == 0
    except subprocess.TimeoutExpired:
        return False


def pins_affected(path: Path) -> bool:
    try:
        text = path.read_text("utf-8", "replace")
    except OSError:
        return False
    if path.name.endswith(".lock"):
        try:
            return any(
                p.get("name") == "transformers" and p.get("version") in AFFECTED
                for p in tomllib.loads(text).get("package", [])
            )
        except tomllib.TOMLDecodeError:
            return False
    found = re.findall(r"^\s*transformers(?:\[[^\]]*\])?\s*==\s*([\w.+-]+)", text, re.M | re.I)
    return any(v in AFFECTED for v in found)


def scan(repo: str, lockfiles: list[str], scratch: Path) -> dict:
    out = dict(repo=repo, cloned=False, locked=False, imports=False, generate=False, custom=[])
    d = Path(tempfile.mkdtemp(dir=scratch))
    try:
        url = f"https://github.com/{repo}"
        if not git(["clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", url, str(d)]):
            return out
        patterns = ["*.py", "*.ipynb", *("/" + p for p in lockfiles)]
        if not git(["sparse-checkout", "set", "--no-cone", *patterns], cwd=d, timeout=900):
            return out
        out["cloned"] = True
        out["locked"] = any(pins_affected(d / p) for p in lockfiles)
        for f in d.rglob("*"):
            if f.suffix not in (".py", ".ipynb") or not f.is_file() or ".git" in f.parts:
                continue
            if f.stat().st_size > MAX_FILE:
                continue
            text = f.read_text("utf-8", "replace")
            if (IMPORT if f.suffix == ".py" else IMPORT_NB).search(text):
                out["imports"] = True
            if GENERATE.search(text):
                out["generate"] = True
            rel = str(f.relative_to(d))
            if LIBRARY_COPY.search(rel):
                continue
            for m in CUSTOM.finditer(text):
                start = text.rfind("\n", 0, m.start()) + 1
                if f.suffix == ".py" and text[start : m.start()].lstrip().startswith("#"):
                    continue  # a comment
                line = text.count("\n", 0, m.start()) + 1
                snippet = text[m.start() : m.start() + 160].split("\n")[0]
                out["custom"].append(dict(file=rel, line=line, text=snippet))
        return out
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main() -> None:
    found = json.loads(Path(sys.argv[1]).read_text())["found"]
    out_dir = Path(sys.argv[2])
    threads = int(sys.argv[sys.argv.index("--threads") + 1]) if "--threads" in sys.argv else 8
    out_dir.mkdir(parents=True, exist_ok=True)
    partial = out_dir / "reach_code.partial.jsonl"
    done = {}
    if partial.exists():
        for line in partial.read_text().splitlines():
            r = json.loads(line)
            done[r["repo"]] = r
    locks: dict[str, list[str]] = {}
    for f in found:
        if f["pkg"] == "transformers":
            locks.setdefault(f["repo"], []).append(f["path"])
    todo = [r for r in sorted(locks) if r not in done]
    print(len(locks), "repositories,", len(todo), "to do", flush=True)
    scratch = Path(tempfile.mkdtemp(prefix="reach_code_"))
    with partial.open("a") as fh, ThreadPoolExecutor(threads) as pool:
        for i, r in enumerate(pool.map(lambda repo: scan(repo, locks[repo], scratch), todo), 1):
            fh.write(json.dumps(r) + "\n")
            fh.flush()
            done[r["repo"]] = r
            if i % 50 == 0:
                print(f"{i}/{len(todo)}", flush=True)
    shutil.rmtree(scratch, ignore_errors=True)
    rows = list(done.values())
    cloned = [r for r in rows if r["cloned"]]
    locked = [r for r in cloned if r["locked"]]
    imports = [r for r in locked if r["imports"]]
    generate = [r for r in imports if r["generate"]]
    custom = [r for r in imports if r["custom"]]
    summary = {
        "repositories": len(rows),
        "not cloned": len(rows) - len(cloned),
        "1 still lock an affected release": len(locked),
        "2 import transformers": len(imports),
        "3 call .generate(": len(generate),
        "4 pass custom_generate": len(custom),
    }
    (out_dir / "reach_code.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
