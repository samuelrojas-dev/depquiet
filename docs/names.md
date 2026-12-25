# Names that nobody has on PyPI

If your project asks PyPI for a name that nobody has there, whoever registers it decides what you install next. That
is how [PyTorch's nightly builds were attacked](https://www.csoonline.com/article/3684468/pytorch-suffers-supply-chain-attack-via-dependency-confusion.html)
in December 2022: one of its packages was only on PyTorch's own index, and somebody took the name on PyPI.

Most of the time nothing warns you. When the newest release of a package asks for such a name, for example in an extra,
pip and uv go back to an older release that does not, and the most that they say is that it does not have the extra. You
get old code, and the day that somebody takes the name you get the newest release, with theirs.

Somebody may have taken the name already, with a package that has almost nothing inside. Then nothing fails at all:
everything installs, and what you get next is up to them.

`depquiet names` finds both.

- [In a project](#in-a-project)
- [Where it looks](#where-it-looks)
- [Almost empty packages](#almost-empty-packages)
- [What to do](#what-to-do)
- [Options and exit codes](#options-and-exit-codes)
- [What it does not see](#what-it-does-not-see)
- [Other tools](#other-tools)

## In a project

```bash
uvx depquiet names
```

It needs nothing installed. With invented packages:

```
The newest release asks for a name that PyPI does not have, so you get an older one:
  acme-office[slides]  requirements.txt:2
      through acme-web
      3.4 asks for acme-fonts, and nobody has that name on PyPI. The newest one that does not is 2.9
      of 3 June 2024, 6 releases back: pip and uv give you that one or an older one, without saying
      why. It has no extra called slides.

Your project asks for names that PyPI does not have:
  acme-billing  requirements.txt:3
      Nobody has that name on PyPI. With --extra-index-url PyPI is asked too, and the higher version
      of the two is taken.

Your files tell people to install names that PyPI does not have:
  acme-toolz  README.md:4
      Nobody has that name on PyPI.

PyPI has these, but there is almost nothing inside:
  acme-print  requirements.txt:4
      through acme-office[paper]
      It has 2 lines of code and one release: 0.1.0, of 3 June 2024. On PyPI it belongs to somebody,
      and acme-office to acme-inc.
```

It sends the names to PyPI and reads what PyPI says about each one, and the file of the ones that are very small. It installs
nothing and runs nothing: not even a `setup.py`, which it only reads.

## Where it looks

1. **Your dependencies.** For each one it takes the newest release that you allow, reads what it asks for with the extras
   that you use, and goes on with the dependencies of the dependencies. If one asks for a name that is not there, it looks
   for the newest older release that does not.
2. **Your own requirements.** `pyproject.toml` (extras, dependency groups, Poetry), `requirements*.txt` and `.in` with the
   files that they include, `setup.cfg`, `setup.py`, and what `uv.lock`, `poetry.lock` and `pdm.lock` took from PyPI, in
   every folder of the repository except the tests.
   - A package that comes from git, a folder or an index that is asked instead of PyPI is not a problem, and is only named.
   - It is one when PyPI is asked as well: `--extra-index-url` and `--find-links` in pip, `index-strategy = "unsafe-..."` in
     uv, a `supplemental` source in Poetry.
   - It is one too when **your own package on PyPI** asks for the name. `tool.uv.sources` only works in your repository: the
     people who install your package get the name without the address, so they are sent to PyPI.
3. **The install commands in your files.** `pip install`, `uv add`, `uvx`, `pipx` and others, in documents, notebooks, the
   messages of your code, Dockerfiles and workflows. One wrong letter in an error message is enough.

A name can also be **taken without a release**, and then whoever has it can publish one at any time, or be **held back by
PyPI** (quarantine) because somebody reported it. The report says which.

## Almost empty packages

When everything that a project needs is on PyPI, a tool that looks for names that nobody has sees no problem. But look at who
has them. A package with two lines of code, that belongs to somebody else than the one that asks for it, may be there only to
hold the name.

It is reported when all of this is true:

- It never had more: no release has a file of 12 kB or more, and the newest one has at most 10 lines of code (1,000 characters),
  does not install other packages and has no types (`.pyi`). The tests, the documents and what a `setup.py` says about the
  package do not count as code.
- PyPI says that it belongs to **other accounts** than every package that asks for it. If your own files ask for it, they are
  the accounts of your own packages.
- It does not belong to an [organization](https://docs.pypi.org/organization-accounts/): PyPI looks at who it is before it
  approves one.

It does not mean that somebody wants to do harm. It can be a friend who took the name to protect it, a project that has not
started, or the author with another account. Look at the package's page, and ask whoever asks for it. If it is fine:

```bash
depquiet names --accept acme-print
```

If its `setup.py` runs programs or uses the network when it is installed, the report says so. Do not install that one to see
what it does.

## What to do

- **A dependency asks for it.** Tell its maintainers. Until they fix it, ask for the version that you need
  (`acme-office[slides]>=3`): then the installation fails, and you do not get an old release without knowing.
- **It comes from your own index.** Do not let PyPI take part. In pip, use `--index-url` with an index that has everything,
  not `--extra-index-url`. In uv, name the index in `tool.uv.sources` and give it `explicit = true`. In Poetry, give the
  dependency its `source`.
- **Your package on PyPI asks for it.** Publish what is missing, or take it out of the extras. What is only for you can go in a
  dependency group, which is not published.
- **A command is wrong.** Correct the name.
- **It is almost empty.** If it was only on your own index, treat it as one that PyPI does not have: do not let PyPI take part. If
  a dependency asks for it, tell its maintainers in private, since they may not know that somebody has it.

Do not register a name that is not yours, not even to protect it: a researcher who did it to prove the point
[lost his PyPI account](https://sensepost.com/blog/2025/depscanner-find-orphaned-packages-before-the-bad-guys-do/). If the
name is in somebody else's package, write to them and to [PyPI's security team](https://pypi.org/security/) in private: an
open issue tells everybody which name is free.

## Options and exit codes

```bash
depquiet names                       # this project
depquiet names ../other --exclude 'docs/*'
depquiet names --accept acme-print   # almost empty, and you know whose it is
depquiet names --json                # every name, also where the report says "and 5 more"
```

`--exclude` is for the files with install commands. It can be repeated, and `--accept` too.

| Exit code | |
|:--|:--|
| `0` | PyPI has every name, and none of the packages is almost empty |
| `1` | there is one that it does not have, or that is almost empty |
| `2` | none among those that it could check, and there is something that it could not: PyPI did not answer about a name, a file cannot be read, or the project has no requirements |

What it could not check is listed as `NOT CHECKED`.

## What it does not see

- PyPI blocks some names, and refuses the ones that are too similar to another. From outside, a blocked name looks like one that
  nobody has. depquiet only knows two cases: the names of Python's own modules, and a name that is the same as another without
  its hyphens. It says so when it is one of them.
- A release that only has source code often does not say what it asks for. Those are listed.
- The settings of your computer, such as `pip.conf` or `UV_INDEX_URL`. If a name comes from an index that only they know, it is
  reported as one that PyPI does not have, which is true.
- Conda's files, a `Pipfile`, and what a `setup.py` computes.
- The older release that it names is the newest that does not ask for the missing name. pip and uv can go further back for other
  reasons.
- npm. The tools below know it.

## Other tools

These look at the names in your own files, some of them for npm too: [confused](https://github.com/visma-prodsec/confused),
[DustiLock](https://github.com/Checkmarx/dustilock), [Confusion Hunter](https://pypi.org/project/confusion-hunter/) and
[ghostpkg](https://pypi.org/project/ghostpkg/), which also reads the commands in your `README.md` and is made for the names that an
AI invents. [Depscanner](https://sensepost.com/blog/2025/depscanner-find-orphaned-packages-before-the-bad-guys-do/) does it with the
repositories of an organization. I found none that also reads what your dependencies ask for, or what your own release on PyPI
sends its users to. If you know one, [tell me](https://github.com/samuelrojas-dev/depquiet/issues) and I will name it here.

CloudSEK looked at [every package of npm](https://cloudsek.com/blog/namesake-npm-3852-unclaimed-package-names-supply-chain-risk) and
found 3,852 such names (December 2026). Dmitry Protsenko counted
[the names that were deleted from PyPI](https://dev.to/protsenko/revival-hijacking-how-deleted-pypi-packages-become-threats-13jk)
and that anybody could take (2025).
