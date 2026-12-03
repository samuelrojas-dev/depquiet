# Fix evidence: is the fixed code loaded? (Python)

An advisory names a package. Its fix commit names files. `--fix-evidence` reads those files
and checks, in the project's environment, whether your imports load them.

```console
$ depquiet --fix-evidence
🔴 ACTION REQUIRED: 3 alerts
   • idna  1 alert  FIX: update to 3.15
     PYSEC-2026-215
     → app.py
     ⚪ fix: the advisory links no fix commit on GitHub.
   • pygments  1 alert  FIX: update to 2.20.0
     PYSEC-2026-2987
     → app.py
     🟡 fix changes pygments/lexers/archetype.py: not loaded at import, but
        pygments.lexers._mapping names it in a string (line 12) and may import it by that name.
   • urwid  1 alert  FIX: update to 4.0.7
     CVE-2026-103022
     → app.py
     🟢 fix changes urwid/display/web.py: your code imports urwid, which does not load
        urwid.display.web; only using urwid.display.web or urwid.web_display would, and
        nothing does.

Fix code of 3 Python alerts: 1 can load later, 1 not loaded by your imports, 1 no fix
commit linked. Evidence only: no alert was filtered.
```

That is a real run on [depquiet-green-pr-demo](https://github.com/samuelrojas-dev/depquiet-green-pr-demo)
(lines wrapped here). Each verdict was checked by running the code: after `import app`,
neither `urwid.display.web` nor `pygments.lexers.archetype` is in `sys.modules`, and
`get_lexer_by_name("adl")`, which the app's `lexer_name()` can call, imports the second.

**Evidence only.** No alert changes verdict and none is hidden. A fix can land in a module
other than the one with the bug, and code can be loaded in ways no reading of it sees.
The line tells you where to look; you decide.

## What it does

1. **Fix commits.** The GitHub commit links in the advisory's OSV record (from OSV.dev;
   for a GHSA id, GitHub's advisory API when OSV.dev does not answer). Of the 2,746 PyPI
   advisories GitHub reviewed that were published in 2026 (as of November 28), 1,639 (60%)
   link one.
2. **Changed files.** From GitHub's API, or a shallow `git fetch` of the commit when the API
   refuses (60 requests an hour without a token; `GITHUB_TOKEN` raises it). A commit never
   changes, so the answer is cached in `~/.cache/depquiet/fix-evidence`.
3. **Modules.** Each changed `.py` file the installed package ships, matched against the
   package's `RECORD`. Tests, docs and repository scripts are skipped.
4. **What loads them.** Every module your code imports (tests aside) and, from those,
   everything imported at import time in the project's `.venv`: module-level imports and the
   parents of every module, through every installed package. `if TYPE_CHECKING:` imports do
   not count.

Then what could load a module later, each one named in the line:

- an import inside a function of a loaded module (it loads if that function runs), and
  everything that module imports in turn;
- a computed import in an ordinary function of a loaded package, which can load any module of
  that package whose name its code lists as a string or defines as a name: Pillow's
  `Image.init()` imports the format plugins named in `PIL/__init__.py`, and dnspython's
  `get_rdata_class()` builds `dns.rdtypes.IN.WKS` from the enum member `WKS`;
- a lazy loader in a module's `__getattr__` (PEP 562), like urwid's (`web_display` →
  `urwid.display.web`): it runs only when that attribute is asked for, so it counts when your
  code or a loaded module uses that name, `from ... import *` included;
- the module's dotted name as a string in a loaded module (pygments' lexer table), in your
  code or in your settings files, or inside a loaded compiled module of the same package (the
  binary is searched for the name, since a C or Cython extension imports by name);
- an entry point, when code that reads its group is loaded (it names the group, or the group
  is named after a loaded package); `console_scripts` are commands, not imports.

When nothing your code loads touches the package at all, the verdict is `not_loaded` whatever
the fix changed in it, C code or shell scripts included.

## The verdicts

| Line | Verdict | Meaning |
|:--|:--|:--|
| 🔴 | `imported` | your code imports a changed module, or uses a name that loads it |
| 🔴 | `loaded` | importing what your code imports loads it; the chain is shown |
| 🟡 | `on_demand` | not loaded at import, but something loaded can load it later |
| 🟢 | `not_loaded` | not loaded by your imports, and nothing found can load it |
| ⚪ | `unknown` | can't tell: no environment, compiled code, shell scripts or data files in the fix, a file your version does not have, a file that does not parse |
| ⚪ | `no_commit` | the advisory links no fix commit on GitHub |
| ⚪ | `unavailable` | the advisory or its commits could not be fetched |

With several changed modules, the strongest verdict wins. When the installed version is not
the one in the alert, the line says which version was read.

A computed import in your code (`importlib.import_module(name)`) does not decide the
verdict: its name comes from a literal or a setting, which are searched for, or from input at
run time, which no reading of the code can know. A `not_loaded` line names it so you can
check it.

## Down to the function

A loaded module is not code that runs: most of a module is functions nobody calls. For a
fix whose modules load (`imported`, `loaded`, `on_demand`), depquiet also reads the fix's
diff and asks whether anything that runs refers to the functions it changes:

1. The diff of each fix commit against its first parent (GitHub's raw files), mapped to the
   functions that hold the changed lines. Every changed function counts, a superset of the
   vulnerable one; a helper the fix adds counts through the existing code that calls it.
2. Inside the vulnerable package, every function that may call a changed one joins it, until
   nothing new joins.
3. The project's code, its config files and every other module that can run are searched
   for a reference to any of them.

```
     🔴 fix changes src/requests/utils.py: your code imports requests.
       🔴 functions: app.py:4 uses get, which calls request in requests.api.
```

A project that imports `requests` but never sends a request gets instead:

```
       🟢 functions: nothing the project runs refers to the changed functions
          (get_netrc_auth) or to the 24 functions of the package that call them.
```

References are resolved, not just matched by name: imports and re-exports
(`requests.get` is `requests.api.get`), `self` and `super()` through class inheritance (the
project's subclasses included), and local variables that hide a global of the same name.
Where the type of an object is unknown, a call `x.name(...)` counts when it can hold the
package's object: always in your code, in another library only if it imports the package,
and for names every dict or file has (`get`, `read`) inside the package only where the class
is imported.

It errs toward "referenced", and says "can't tell" when it cannot follow the code:

- a changed `__iter__`, `__enter__` or other special method stands for its whole class;
- reading a changed property counts, like a call;
- a change at module level runs at import, except imports, metadata (`__version__`,
  `__all__`, docstrings), `if __name__ == "__main__":` and `if TYPE_CHECKING:` blocks;
- a changed constant counts where it is used, and so does a name built from it at import
  (`WORD = re.compile(PATTERN)`, `decode = Decoder()`); building it is not using it;
- subclassing a class, or reading `func.__doc__`, calls nothing;
- a changed function with a decorator that may register it (`@app.route`) is "can't tell",
  and so is one the package registers at import (`Image.register_save("AVIF", _save)`): it
  runs when that registry is used for it, a file format or an event the code does not show;
- an object a constructor keeps (`self.single = SingleItemDecoder()`) is not a call: it
  counts where the object that keeps it is used;
- so is a computed lookup whose result is called (`getattr(obj, name)()`), in your code or in
  the vulnerable package, unless it has a literal prefix (`"visit_" + kind`), which names
  the methods it reaches;
- a function the installed version does not have (the code moved) is "can't tell".

Limits: another library that receives the package's object without importing the package,
and calls a changed method on it, is missed. So is code reached only from a native extension
or through `eval`. On a very large project the check stops after 15 minutes and the rest
say "can't tell". Evidence only, like the rest: it changes no verdict.

## On a real project

mitmproxy at commit `0466185` (51 pip-audit alerts), read against the environment of its
refreshed lock, so most packages were read one release after the one in the alert (each
line says so):

| Verdict | Alerts |
|:--|--:|
| imported | 3 |
| loaded | 12 |
| on_demand | 3 |
| not_loaded | 30 |
| no_commit | 3 |

The 15 `imported` and `loaded` are pyasn1 (8), tornado (4) and urllib3 (3); pyasn1 through
chains like `ldap3 → ldap3.core.connection → ... → pyasn1.codec.ber.decoder`, from
`mitmproxy/addons/proxyauth.py`. The 30 `not_loaded` are urwid's web display (1) and packages
mitmproxy's `dev` group brings in: virtualenv (19) and filelock (9) through tox, and pytest
(1), which only the tests import. Those are imports; tox still runs virtualenv as a tool (see
Limits). The 3 `on_demand` are pygments' lexer table and two setuptools modules that
mitmproxy's PyInstaller hook (`mitmproxy/utils/pyinstaller/`) can load through
`PyInstaller.utils.hooks`.

## Eight popular projects

The [fix-evidence benchmark](../.github/workflows/fix-evidence-bench.yml) runs depquiet 0.68.2
on eight uv projects at pinned commits, each in a temporary environment synced from its
`uv.lock` on GitHub Actions (run of December 1, 2026). One advisory per package counts once.

| Project | Alerts | Imported or loaded | Can load later | Not loaded | Can't tell | No fix commit |
|:--|--:|--:|--:|--:|--:|--:|
| posthog | 257 | 163 | 12 | 17 | 25 | 40 |
| langflow | 83 | 25 | 27 | 12 | 18 | 1 |
| mitmproxy | 51 | 15 | 3 | 30 | 0 | 3 |
| mlflow | 24 | 0 | 2 | 11 | 9 | 2 |
| saleor | 7 | 7 | 0 | 0 | 0 | 0 |
| **Total** | **422** | **210** | **44** | **70** | **52** | **46** |

- **mealie and paperless-ngx: 0 Python alerts** at their commits (checked against PyPI's
  advisory data too: 151 and 265 packages, none with an advisory).
- **zulip: not measured.** Its environment did not build (`uv sync` failed on a package
  build), so its 48 alerts are "can't tell".
- Of the 324 alerts with a verdict, **65% change code the project loads**, 14% code it can
  load later, and 22% code it does not load. 59 of the 70 "not loaded" are tools the projects
  run rather than import: virtualenv (41), filelock (9), datamodel-code-generator (8), pytest (1).
- "Can't tell" is mostly fixes in C or Rust (Pillow, cryptography) and packages a plain
  `uv sync` does not install (posthog's transformers).

So the evidence is not a way to ignore most alerts: two in three fixes touch loaded code. It
says which ones, and why the others are not.

Each verdict class was checked by hand on real code before these numbers: four false
`not_loaded` found that way were fixed first (0.68.0 to 0.68.2: entry points, Pillow's
plugin loader, what later-loaded modules import, dnspython's enum-built module names).

## Use

```bash
uvx --with pip-audit depquiet --fix-evidence   # terminal: one line under each Python alert
depquiet --fix-evidence --json                 # "fix_evidence" on each result
```

The check reads the installed packages. It uses the project's `.venv` when there is one. A
uv project without one, a fresh clone for instance, gets a temporary environment synced from
`uv.lock` (`uv sync --frozen --no-install-project`), removed afterwards: the project's folder
is not touched, but installing can run a package's build hooks, so run it on projects you
trust. Other projects without a `.venv` are read in the Python that runs depquiet, which is
where `pip install -r requirements.txt` puts them in CI.

With `--fix-plan --fix-plan-report`, the pull request description gets an "Is the fixed code
loaded?" table, and so does the Action's dashboard issue; filtered alerts stay out of it.

In the GitHub Action, `fix-evidence: true`. In the MCP server, `triage_alerts` takes
`fix_evidence: true`.

## Limits

- Python only. For JavaScript and TypeScript on GitHub Enterprise Cloud, GitHub's
  [reachability analysis](https://github.blog/changelog/2026-10-28-prioritize-dependabot-alerts-with-reachability-analysis/)
  goes to the function level.
- Module level: a loaded module counts as loaded even when the vulnerable function in it is
  never called.
- Commits on GitHub only; a fix on GitLab or in a release tarball is `no_commit`.
- Static: a plugin picked at run time, code run through `exec`, or a name assembled from
  pieces is not seen.
- Imports only. A tool you run as a command (tox, virtualenv, pip, a CLI in CI) is not your
  code's imports: `not_loaded` for virtualenv does not mean the `activate` script it writes
  into new environments is never used.
