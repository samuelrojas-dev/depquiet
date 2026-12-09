"""Of the repositories that lock a left-out release, how many can reach the bug.

A wrong range says nothing about exposure. For one advisory at a time, this reads every
repository `reach.py` found (a shallow clone of only its Python files, notebooks and the
lockfile that matched, at the default branch) and counts how far down it gets:

1. the lockfile still pins an affected release at the default branch
2. Python code or a notebook imports the package
3. it uses the API the bug is in (a broad proxy)
4. it makes the call that reaches the bug. Whether the input can come from someone else is
   for a person to read: the study reads every level-4 match by hand.

Each profile below states the call, found by reading the advisory's fix first. Comments and
committed copies of the package itself (a virtualenv, a vendored copy) are not counted.
Repositories that cannot be cloned are counted apart. Matches stay in the local output and are
not published: the study reports counts only.

transformers, GHSA-x9r9-c232-4q39: `GenerationMixin.load_custom_generate()` writes the Hub
repository's `custom_generate/generate.py` to the module cache before it checks
`trust_remote_code`. The only call that reaches it without the user's consent is
`generate(custom_generate="org/repo")`: loading a model with `trust_remote_code=True` also calls
it, but then the user already agreed to run that code, and the deprecated generation modes that
route to a Hub repository refuse to load it without `trust_remote_code=True`.

django, GHSA-vrcr-9hj9-jcg6: `getInnerText()` in the XML serializer is quadratic on crafted
XML, and only the XML `Deserializer` calls it. So the call is deserializing the "xml" format:
`serializers.deserialize("xml", ...)`, the xml_serializer module, or `get_deserializer("xml")`.
`loaddata` with an XML fixture also gets there, but a fixture is the project's own file, not
input from someone else, and fixture files are not read here.

nltk, GHSA-9r6g-266r-89x4: five Stanford wrappers (StanfordPOSTagger, StanfordNERTagger,
StanfordParser, StanfordDependencyParser, StanfordNeuralDependencyParser) run the JAR at the
path they are given without checking it. The call is creating one of them; whether the JAR path
can come from someone else is read by hand.

Usage: python reach_code.py found.json out_dir --package transformers|django|nltk [--threads N]
"""

import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reach import TARGETS


@dataclass(frozen=True)
class Profile:
    advisory: str
    level3: str  # what level 3 counts, for the summary
    level4: str
    uses: re.Pattern[str]
    call: re.Pattern[str]
    library_copy: re.Pattern[str]


PROFILES = {
    "transformers": Profile(
        advisory="GHSA-x9r9-c232-4q39",
        level3="call .generate(",
        level4="pass custom_generate",
        uses=re.compile(r"\.generate\s*\("),
        call=re.compile(r"""["']?\bcustom_generate["']?\s*[=:]"""),
        library_copy=re.compile(r"(?:^|/)transformers/(?:generation|models)/"),
    ),
    "nltk": Profile(
        advisory="GHSA-9r6g-266r-89x4",
        level3="use the Stanford wrappers",
        level4="create a Stanford tagger or parser",
        uses=re.compile(r"\bstanford\b|Stanford\w*(?:Tagger|Parser)", re.I),
        call=re.compile(
            r"\bStanford(?:POSTagger|NERTagger|Parser|DependencyParser|NeuralDependencyParser)\s*\("
        ),
        library_copy=re.compile(r"(?:^|/)nltk/(?:tag|parse)/stanford"),
    ),
    "django": Profile(
        advisory="GHSA-vrcr-9hj9-jcg6",
        level3="deserialize with Django's serializers",
        level4="deserialize XML",
        uses=re.compile(r"serializers\.deserialize\s*\(|\bget_deserializer\s*\(|\bDeserializer\b"),
        call=re.compile(
            r"""deserialize\s*\(\s*["']xml["']|get_deserializer\s*\(\s*["']xml["']"""
            r"|\bxml_serializer\b"
        ),
        library_copy=re.compile(r"(?:^|/)django/core/serializers/"),
    ),
}
VENV = re.compile(r"(?:^|/)(?:site-packages|dist-packages)/")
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


def pins_affected(path: Path, package: str, affected: set[str]) -> bool:
    try:
        text = path.read_text("utf-8", "replace")
    except OSError:
        return False
    if path.name.endswith(".lock"):
        try:
            return any(
                str(p.get("name", "")).lower() == package and p.get("version") in affected
                for p in tomllib.loads(text).get("package", [])
            )
        except tomllib.TOMLDecodeError:
            return False
    pin = rf"^\s*{re.escape(package)}(?:\[[^\]]*\])?\s*==\s*([\w.+-]+)"
    return any(v in affected for v in re.findall(pin, text, re.M | re.I))


def scan(repo: str, lockfiles: list[str], package: str, scratch: Path) -> dict:
    profile = PROFILES[package]
    affected = set(TARGETS[package])
    imports_py = re.compile(rf"^\s*(?:from\s+{package}[\s.]|import\s+{package}\b)", re.M)
    imports_nb = re.compile(rf"(?:from {package}[ .]|import {package}\b)")
    out = dict(repo=repo, cloned=False, locked=False, imports=False, uses=False, calls=[])
    d = Path(tempfile.mkdtemp(dir=scratch))
    try:
        url = f"https://github.com/{repo}"
        if not git(["clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", url, str(d)]):
            return out
        patterns = ["*.py", "*.ipynb", *("/" + p for p in lockfiles)]
        if not git(["sparse-checkout", "set", "--no-cone", *patterns], cwd=d, timeout=900):
            return out
        out["cloned"] = True
        out["locked"] = any(pins_affected(d / p, package, affected) for p in lockfiles)
        for f in d.rglob("*"):
            if f.suffix not in (".py", ".ipynb") or not f.is_file() or ".git" in f.parts:
                continue
            if f.stat().st_size > MAX_FILE:
                continue
            rel = str(f.relative_to(d))
            if VENV.search(rel) or profile.library_copy.search(rel):
                continue
            text = f.read_text("utf-8", "replace")
            if (imports_py if f.suffix == ".py" else imports_nb).search(text):
                out["imports"] = True
            if profile.uses.search(text):
                out["uses"] = True
            for m in profile.call.finditer(text):
                start = text.rfind("\n", 0, m.start()) + 1
                if f.suffix == ".py" and text[start : m.start()].lstrip().startswith("#"):
                    continue  # a comment
                line = text.count("\n", 0, m.start()) + 1
                snippet = text[m.start() : m.start() + 160].split("\n")[0]
                out["calls"].append(dict(file=rel, line=line, text=snippet))
        return out
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main() -> None:
    found = json.loads(Path(sys.argv[1]).read_text())["found"]
    out_dir = Path(sys.argv[2])
    package = sys.argv[sys.argv.index("--package") + 1]
    threads = int(sys.argv[sys.argv.index("--threads") + 1]) if "--threads" in sys.argv else 8
    profile = PROFILES[package]
    out_dir.mkdir(parents=True, exist_ok=True)
    partial = out_dir / f"reach_code_{package}.partial.jsonl"
    done = {}
    if partial.exists():
        for line in partial.read_text().splitlines():
            r = json.loads(line)
            done[r["repo"]] = r
    locks: dict[str, list[str]] = {}
    for f in found:
        if f["pkg"] == package:
            locks.setdefault(f["repo"], []).append(f["path"])
    todo = [r for r in sorted(locks) if r not in done]
    print(len(locks), "repositories,", len(todo), "to do", flush=True)
    scratch = Path(tempfile.mkdtemp(prefix="reach_code_"))
    with partial.open("a") as fh, ThreadPoolExecutor(threads) as pool:
        work = pool.map(lambda repo: scan(repo, locks[repo], package, scratch), todo)
        for i, r in enumerate(work, 1):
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
    uses = [r for r in imports if r["uses"]]
    calls = [r for r in imports if r["calls"]]
    summary = {
        "advisory": profile.advisory,
        "repositories": len(rows),
        "not cloned": len(rows) - len(cloned),
        "1 still lock an affected release": len(locked),
        f"2 import {package}": len(imports),
        f"3 {profile.level3}": len(uses),
        f"4 {profile.level4}": len(calls),
    }
    (out_dir / f"reach_code_{package}.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
