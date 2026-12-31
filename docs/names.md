# Names that nobody has

If your project asks PyPI or npm for a name that nobody has there, whoever registers it decides what you install next. That
is how [PyTorch's nightly builds were attacked](https://www.csoonline.com/article/3684468/pytorch-suffers-supply-chain-attack-via-dependency-confusion.html)
in December 2022: one of its packages was only on PyTorch's own index, and somebody took the name on PyPI.

Most of the time nothing warns you. When the newest release of a package asks for such a name, for example in an extra,
pip and uv go back to an older release that does not, and the most that they say is that it does not have the extra. You
get old code, and the day that somebody takes the name you get the newest release, with theirs.

The people who follow your instructions are in the same place. `npx acme-tool` runs whatever npm has under that name, right
away, and so does `uvx acme-tool` with PyPI. If a guide, an error message or the configuration of an MCP server has a name
that nobody has, the command only fails until somebody takes it.

Coding agents are in a worse place. In a terminal, npx asks you before it downloads something. When nobody is at the keyboard
(an agent, CI) it does not ask, and goes on. Instructions for an agent such as "run `npx acme-tool guide`" are fine while the
package that has that program is installed. In a new clone it is not, and npx asks npm for `acme-tool`.

And npm asks for some names by itself. Many packages bring a part for each kind of computer (`acme-linux-x64`, `acme-win32-x64`),
which they list as optional. When npm does not have one of them, it installs the rest and says nothing.

Somebody may have taken the name already, with a package that has almost nothing inside. Then nothing fails at all:
everything installs, and what you get next is up to them.

Or with one that looks like a real package. Somebody goes through a list of names that guides ask for and that nobody has,
takes them, and fills each one with code that an AI wrote. Nothing is empty, nothing fails, and your guide sends people to a
stranger. What gives it away is the date: **your files had the name before the registry did**.

Some of those packages are malware. When npm finds out, it takes the package away and keeps the name, with an empty package. The
command in your guide works again and does no harm, so nobody looks at it, and nobody hears that for some days or weeks it
installed something else.

And there are the names of your own new packages. The code is on GitHub for weeks or months before the first release, and in the
meantime anybody can take the name.

An address of GitHub has a name in it too. `pip install git+https://github.com/acme-dev/tool` goes on working after `acme-dev`
changes its name to `acme`, because GitHub sends the old address to the new one. But the old name
[is free for anybody](https://docs.github.com/articles/changing-your-github-username), and whoever takes it and makes a repository
called `tool` gets everybody who still uses that address.

And a domain is a name that somebody pays for every year. A program changes its domain, or the company closes, and nobody renews
the old one. `curl https://get.acme-old.dev | sh` fails for some months, until somebody registers the domain for a few dollars.

Last, a good name can have a bad release. When somebody hijacks a package, `"acme-settings": "^0.2.0"` gets what they published,
until the registry removes it. Sometimes the registry forgets one.

`depquiet names` finds all of these.

- [In a project](#in-a-project)
- [Where it looks](#where-it-looks)
- [Almost empty packages](#almost-empty-packages)
- [Names that somebody took after you](#names-that-somebody-took-after-you)
- [Names that were malware](#names-that-were-malware)
- [Malware with the next install](#malware-with-the-next-install)
- [Accounts of GitHub that are not there](#accounts-of-github-that-are-not-there)
- [Accounts of GitHub that are newer than your files](#accounts-of-github-that-are-newer-than-your-files)
- [Domains that nobody has](#domains-that-nobody-has)
- [Your packages that are not published yet](#your-packages-that-are-not-published-yet)
- [The names of your packages without the scope](#the-names-of-your-packages-without-the-scope)
- [Your list of plugins](#your-list-of-plugins)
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

Your files tell people to install names that npm does not have:
  acme-mcp  .mcp.json:3, docs/start.md:12
      Nobody has that name on npm.
  acme-run  .claude/skills/use-acme/SKILL.md:9
      Nobody has that name on npm. It is a program of acme-tools. Where that one is not installed, npx
      asks npm for acme-run, and with an agent or in CI it does not ask you first. Write npx
      --package=acme-tools acme-run.

npm installs these by itself with your packages, and it does not have them:
  acme-core-win32-x64  asked by acme-core 2.1.0 (package-lock.json)
      Nobody has that name on npm.
They are optional, so npm goes on without them and says nothing. If somebody takes one of the names,
the next install brings what they put there.

PyPI has these, but there is almost nothing inside:
  acme-print  requirements.txt:4
      through acme-office[paper]
      It has 2 lines of code and one release: 0.1.0, of 3 June 2024. On PyPI it belongs to somebody,
      and acme-office to acme-inc.

Your files had these names before PyPI did, and somebody has them there now:
  acme-tool  docs/start.md:3
      Your files ask for it since 10 March 2026. Its first release on PyPI is of 2 October 2026, and
      it belongs to somebody. It has no link to you.
If the package is yours, or you know whose it is, use --accept. If not, whoever has it decides what
the people who follow your files install: take the name out of them, and write to PyPI in private.

npm took these packages away, and your files still ask for them:
  acme-deploy  README.md:15
      It is listed as malware (MAL-2026-0000). Its first release was of 3 June 2026, and npm has the
      name since 27 June 2026. Your files ask for it since 10 March 2026: from 3 June 2026 to 27 June
      2026, whoever did what they say got what somebody had put there.
npm keeps these names and has an empty package there, so today the command does no harm. Correct it,
and look for the old package in the computers and the CI that may have run it.
```

It asks DNS and the registries of domains about [the domains that you take code from](#domains-that-nobody-has).
It sends the names to PyPI and npm and reads what they say about each one, and the file of the Python packages that are very
small. It asks [OSV.dev](https://osv.dev) whether the names of the report have a record of malware. It installs nothing and runs
nothing: not even a `setup.py`, which it only reads.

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
3. **The install commands in your files.** `pip install`, `uv add`, `uvx`, `pipx` and others, and for npm `npm install`,
   `npx`, `npm create`, `yarn`, `pnpm` and `bun`, in documents, notebooks, the messages of your code, Dockerfiles, workflows,
   and the instructions for coding agents (`AGENTS.md`, `SKILL.md`, the rules of Cursor). One wrong letter in an error message
   is enough. When the name is a program of one of your packages, it says which one.
   - **Messages without a command.** `raise RuntimeError("You must install acme_auth")`: whoever reads that writes
     `pip install acme_auth`. It counts when the same file imports the module and goes on without it. Sometimes the package has
     another name than the module, and then the message sends people to the wrong one. Or it is a package that only your
     company has, and nobody outside can know that.
4. **The MCP servers.** What a configuration starts with `npx` or `uvx` (`"command": "npx", "args": ["-y", "acme-mcp"]`), in
   files such as `.mcp.json` and in the documents that people copy it from. The server usually gets your keys, and starts
   again every day.
5. **Your `package.json` files**, except what comes from a folder, git or another registry (`.npmrc`, `.yarnrc.yml`). In
   `optionalDependencies`, npm goes on without a package that is not there, and does not say so.
6. **The optional parts of your npm packages.** What the packages in your `package.json` files list in `optionalDependencies` in
   their newest release, and what every package in a `package-lock.json` or `npm-shrinkwrap.json` asks for and the lockfile does
   not have: npm leaves out the ones that it did not find.

A name can also be **taken without a release**, and then whoever has it can publish one at any time, or be **in quarantine on
PyPI**: somebody had it, and PyPI stopped the installs because it may be malware. Then look for that package in the computers and
the CI that did what your files say. On npm it can be one that **was removed**, and others can take those. The
report says which.

A name with a scope, such as `@acme/tool`, can only be published by whoever has the scope. When somebody has it, the name is
only mentioned at the end. Look at who that is: the scope of a company can belong to another person.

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

## Names that somebody took after you

You write `pip install acme-tool` in a guide, for a package that you want to publish, that has another name, or that a program
wrote there by mistake. It is never published. Months later somebody takes the name, and the command works, with their code.

For every name in your requirements, your `package.json` files and your install commands that is **new on PyPI or npm (the last
year)**, it asks git since when your files have it. The name is reported when they had it more than a day before its first
release, unless the registry and your files say that it is yours: the account, the owner of the repository, the author or the
description are the same. A package of an [organization](https://docs.pypi.org/organization-accounts/) of PyPI is not reported
either.

Only the owner of a scope of npm can publish `@acme/tool`, but a scope that nobody has is free too. If your guide or your skill
tells people to run `npx @acme/tool` before you publish it, somebody can make the scope first. So a name with a scope in a command
is reported when everything in that scope is newer than your files, and it has 5 other packages at most: a scope with an older
package, or with many, was already of somebody.

The last year does not count when there is **almost nothing inside** the package: then it is reported however long ago somebody took
the name, with the day of both. That includes a package without code that asks for others, unless it looks like another name of one
of them, as `acme` would be for `acme-core`, or it asks for a package that your project makes.

It is a question, not an accusation. It can also be a partner who published the package after you wrote about it, somebody who
did it for the author, or your own package without a link to your repository. If you know whose it is, use `--accept`, and if it
is yours, give it that link: `project.urls` in `pyproject.toml`. And no report does not mean that a package is yours: look at its
page.

It needs the history of the repository. A shallow clone, as `actions/checkout` makes by default, does not have it, and the report
says so: use `fetch-depth: 0`.

I tried it on 145 well-known projects, taken at random from the ones whose documents have commands for Python. It reported one
name, and it was true: somebody else than its authors had published the package. For npm I tried it on 162 projects taken at random
from the ones whose files ask for its packages, about 11,800 names in all. It reported one name, and that was true too: a
security company had taken it, with an empty package, so that nobody else could.

### When one account has several

One name can be a coincidence. If one account has three or more of the names that are almost empty or that somebody took after you,
the report says it on its own:

```
3 of these names belong to one account on PyPI, acme-bot: acme-fonts, acme-print, acme-speech. It
published all of them on 3 June 2024. Look at that account first.
```

That is what it looks like when somebody reads the requirements of a project and takes every name that is free. One new release of
each is all it needs to reach the people who install the project. It happens to projects that keep some of their packages on a
server of their own and install them with `--find-links` or `--extra-index-url`: pip asks PyPI too, and takes the higher version of
the two. In JSON it is `same_account`.

## Names that were malware

When npm removes a package because of what was inside, it publishes an empty one in its place (`0.0.1-security`), and nobody else
can have the name. If your files still ask for it, the report has:

- the record of the malware, from the [OpenSSF's list](https://github.com/ossf/malicious-packages) in OSV.dev;
- from when to when somebody else had the name, as npm tells it;
- since when your files have it. If they had it in those days, whoever did what they say got what was there.

A record says that npm or a scanner classified the package as malware. It does not always say what it did, and some of them were
the test of a researcher. depquiet cannot see whether somebody installed it.

A program of one of your dependencies (`npx acme-run`) is left out, because it is there before anybody runs it. The names that npm
keeps without a record of malware, and the ones that are part of Node.js, such as `fs`, are only named at the end: installing them
does nothing.

The report also says when a name that nobody has today, or that somebody took after you, has a record of malware.

## Malware with the next install

A lockfile keeps you on the versions that it has. Without one, and in every update, your ranges decide: `^0.2.0` gets the newest
0.2.x that npm has that day. A scanner that reads your lockfile only sees a bad release once it is in there, and by then it
has been installed.

```
An install without a lockfile, or an update, brings MALWARE today:
  acme-settings ^0.2.0  package.json
      npm gives 0.2.2 for that today, and it is listed as malware (MAL-2026-1). There is no record of
      malware for 0.2.0, nor for 0.9.0, the newest: ask for exactly one of them.
```

depquiet asks OSV.dev which of the packages in your `package.json` files and your Python requirements have a record of malware. For
those it works out the version that npm or pip would choose today, and looks that one up. In December 2026 we compared its choice
with npm's own code on 12,512 ranges of 60 packages, and there was one difference, in a kind of tag that it does not read.

This is rare, and most useful in the hours of an attack. We also tried it with the main `package.json` of 9,730 public
repositories: none of their ranges got malware, and there was no false alarm.

When something contradicts the record ([Reports that may be false alarms](malware.md#reports-that-may-be-false-alarms)), the report
says what, and the exit code does not change.

## Accounts of GitHub that are not there

```
Your files use addresses of GitHub whose account is not there:
  acme-dev/tool  README.md:14, src/acme/audio.py:88
      GitHub sends it to acme/tool today, until somebody registers acme-dev. Write acme/tool, with a
      commit after it, or the sha256 of the file.
  acme-labs/kit  docs/install.md:20
      There is no account acme-labs, and no such repository.
Whoever registers the account and makes a repository with that name puts their code in every place
that uses the address. GitHub keeps some old addresses of repositories from being used again, and
that cannot be seen from outside.
```

It looks at what installs, runs or downloads something: `git+https://github.com/...` in requirements, documents and the messages
of your code, `git = "https://github.com/..."` in a TOML file, `git clone`, `curl` and `wget`, the actions of your workflows, the
hooks of pre-commit, and `github:acme/tool` for npm. Also the plugins and the skills of coding agents, because an agent does what
is written in them: `claude plugin marketplace add acme/tool`, `npx skills add acme/tool`, `gemini extensions install https://...`.
And `go install github.com/acme/tool@latest`, `cargo install --git`, `brew tap`, `gh extension install`, `asdf plugin add`,
`helm plugin install`, the `source` of a module of Terraform, the `GIT_REPOSITORY` of CMake and the resources of Kustomize. A
template that `degit`, `giget`, `cookiecutter` or `copier` copies, and `gh repo clone`. A link that people only read is not one of
these. [In a program](#in-the-code-of-a-program) it looks at some more.

An address with a whole commit (40 letters and numbers) is left out: nobody can make another repository that has the same commit.
A tag or a branch is not enough, because whoever has the repository chooses what they are.
The actions of a workflow that is in the [lock file of GitHub
Actions](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles) are left out too: it has the number of
each repository and of its owner, and GitHub compares them in every run.

It asks GitHub two things, and needs no token: where the address leads, and, when that is to somebody else or nowhere, whether the
account of the address is still there.

- **The account is not there.** That is in the report, and the exit code is `1`.
- **The account is there, and GitHub sends the address to another one.** Most of the time somebody gave the repository to an
  organization. It is named at the end, and does not change the exit code. Write the new address. When the account is newer than
  your file, somebody took the name, and that is [another part of the report](#accounts-of-github-that-are-newer-than-your-files).
- **The account is there, and the repository is not.** Only that account can make it, or it is private. It is named at the end.

### In the code of a program

```
  acme-dev/tool  src/setup.ts:24
      GitHub sends it to acme/tool today, until somebody registers acme-dev. Write acme/tool, with a
      commit after it, or the sha256 of the file.
```

A guide says `claude plugin marketplace add acme-dev/tool`. A program that does it for its users has the same command as a
list, often with one word in each line:

```ts
await run("claude", [
  "plugin",
  "marketplace",
  "add",
  "acme-dev/tool",
]);
```

A search for the command does not find that. When the company changes its name, it is easy to correct the guides and forget this
line, and it stays in every version that people already have. depquiet reads these in Python, JavaScript, TypeScript, Go, Rust,
Ruby, PHP, C#, Java, Kotlin, Swift, Dart, Lua and shell, and in JSON, YAML and TOML files:

- **Commands that are lists**: `git clone`, the plugins and the skills of coding agents, `gh extension install`, `gh repo clone`,
  `brew tap`, `cargo install --git` and `degit`.
- **What it downloads**: a file of a release, the code of a repository (`/archive/`, `codeload.github.com`), a file from
  `raw.githubusercontent.com`, and the question of which release is the last one (`api.github.com/repos/.../releases`). It is left
  out when a sha256 or a whole commit is within 6 lines, because another file would not be the same. What goes directly to a shell
  (`curl ... | sh`) is not: nothing compares it. Pictures, texts, licenses, the schemas of JSON files and what is in a comment are
  left out too.
- **Templates**: `degit("acme-dev/templates/next#main")`, also when a part of the path is a variable, and `gh:acme-dev/templates`.
- **Settings**: the plugins of a project (`extraKnownMarketplaces` in `.claude/settings.json`, and the list of a marketplace),
  unless they say which commit.
- **Where it looks for its own updates**: `provider: github` of electron-builder, `updateElectronApp`, the `self_update` of Rust,
  the `selfupdate` of Go, `GithubSource` of Velopack and Squirrel, the Plugin Update Checker of WordPress, and the questions about
  releases with Octokit, `go-github` and PyGithub. The people who have an old version of the program ask that address for ever.

Many programs do not write the address in one piece:

```sh
REPO="${REPO:-acme-dev/tool}"
curl -fsSL "https://github.com/${REPO}/releases/latest/download/tool.tar.gz" | tar xz
```

depquiet puts the variables in their place, and says the line that sets them, because that is the one to correct. It knows the way
that each of these languages does it: `${REPO}`, `{REPO}`, `#{REPO}`, `\(repo)`, `"..." + REPO`, `Sprintf("...%s", repo)`,
`"...{}".format(repo)`, `${{ env.REPO }}` and others; what a variable is when nobody says another thing, as in the example; and a
list of programs, such as `[{"repo": "acme-dev/one"}, {"repo": "acme-labs/two"}]`. When the address is in a function, it looks at
what the same file calls the function with: `install acme-dev/tool`, `download("acme-dev", "tool")`. A constant (`ACME_REPO`) can be in another file
of the project, if they all say the same. Nothing is run, so what a program computes stays unknown.

### Pages

```
  acme-dev.github.io/charts  README.md:31, deploy/Chart.yaml:9
      There is no account acme-dev, so nothing is there today. GitHub does not send the pages of an
      old account to the new one.
```

Charts of Helm, scripts and packages for Linux are often at an address such as `https://acme-dev.github.io/charts`. When its owner
changes the name of the account, GitHub sends the old address of a repository to the new one, but
[not the one of a page](https://github.blog/news-insights/product-news/repository-redirects-are-here/): it stops working. Whoever
registers `acme-dev` can put something there again, and it reaches everybody who still has the address.

depquiet looks at what takes something from a page: `helm repo add` and `--repo`, the `repository` of a `Chart.yaml` or of
Terraform, the `repoURL` of Argo CD, `curl` and `wget`, `kubectl apply -f`, a repository of apt or yum, `--extra-index-url` and
`--find-links` of pip, and `<script src>` in a page of yours. It asks GitHub if the account is there, and never opens the page.

### What GitHub protects

Not every one of these can be attacked. GitHub
[never gives some of the old addresses again](https://docs.github.com/en/account-and-profile/reference/username-reference): those
with an action of its Marketplace, or with more than 100 clones or 100 uses in GitHub Actions in the week before the account changed
its name. The name of a deleted account is
[free after 90 days](https://docs.github.com/en/account-and-profile/reference/personal-account-reference). In all these cases the
address in your file is wrong anyway.

GitHub hides some accounts, for example for spam. Their page answers 404, as if nobody had the name, but nobody can take it.
depquiet does not count those: it asks for the picture of the account (`https://github.com/acme.png`), and they still have one.

## Accounts of GitHub that are newer than your files

```
Your files had these addresses of GitHub before somebody made the account:
  acme-dev/tool  README.md:14
      The account acme-dev was made on 17 November 2026. GitHub sends the address to acme/tool until
      they make a repository called tool.
  acme-labs/kit  docs/install.md:20
      The account acme-labs was made on 3 June 2026, and the repository on the same day. It is not
      what was there before.
Whoever has one of these accounts decides what is at that address. It can be the same people, who
keep their old name so that nobody else gets it, and that cannot be seen from outside. Write the new
address, with a commit after it or the sha256 of the file, or take it out. If you know whose the
account is, use --accept.
```

When somebody has taken the old name already, the account is there and the address works, so a tool that asks whether the account
exists sees no problem. The date gives it away: **your file had the address before the account was made**.

depquiet finds out when each account was made, and looks in the history of your project whether the file had the address the day
before. When a repository is at that address, it looks at its date in the same way. If the file did not have the address before the
repository was made, that is the one that it means: its owner brought it to the new account, or somebody wrote the address again.

- **With a token** in `GITHUB_TOKEN`, `GH_TOKEN` or `DEPQUIET_GITHUB_TOKEN`, the API of GitHub says the day of every account and of
  every repository. The token needs no permission. If it is not good any more, the report names the accounts without a date.
- **Without one**, it knows the month, and only for the accounts whose repository is not at the address any more. The address of the
  picture has the number of the account, and the numbers go up with time: we compared them with the dates of 14,000 accounts.

It needs the whole history of the project. In GitHub Actions, give `actions/checkout` the option `fetch-depth: 0`.

## Domains that nobody has

```
Your files take code from domains that nobody has:
  acme-old.dev  scripts/deploy.sh:4, README.md:41
      The registry of .dev says that nobody has it.
  acme-data.ai  Dockerfile:34
      It expired on 5 June 2026, and nobody renewed it. Its owner can still get it back for some days.
      Then anybody can register it.
Whoever registers one of these domains decides what everybody who uses the address installs or runs.
If it was yours, register it again today. If it was of somebody else, take the address out, and tell
them in private before you talk about it.

Your program asks domains that nobody has:
  acmee-api.com  src/send.js:35
      The registry of .com says that nobody has it.
Whoever registers one of these domains gets what your program sends there, such as the key of its
user, and answers in its place. Look whether the address is right.
```

A tool that looks for broken links tells you that a link is broken. This looks at the ones that matter, and at whether somebody else
can have them.

**What takes code.** `curl` and `wget` when what they bring is run or written to a file, `ADD` in a Dockerfile, a download of a
program (`.exe`, `.deb`, `.whl`, `.sh`...), `--index-url`, `--extra-index-url` and `-f` of pip, the sources of uv and Poetry, the
registry of npm and Yarn, the repositories of Debian, Helm, Maven and Gradle, a `<script>` of a page, and the address where a program
looks for its updates. One with a sha256 next to it, or with `integrity`, is left out: a file that changed does not pass. `curl ... |
sh` never is, because nobody compares it.

**What your program asks.** The other addresses that are a text of their own in the code: `url || "https://acmee-api.com"`. One typo
there, and the key of your user goes to a domain that anybody can register. The links to read, such as a home page, the names of a
schema and the comments are left out.

How it knows whether somebody has a domain:

1. For the addresses that your program asks, it first asks DNS, as any program does. When DNS knows the host, that is all. The
   domains that you take code from go on to the next step anyway.
2. It asks the registry of the domain with [RDAP](https://www.icann.org/rdap), the public service of the registries. "Not found" means
   that nobody has it. `redemption period` and `pending delete` mean that it expired: for some weeks its owner, and nobody else, can
   get it back.

It opens no page of these domains, and never tries to register one.

**A domain that somebody registered after you.** If somebody has taken it already, everything works and nothing looks wrong. The date
gives it away, as with the names of PyPI: your file took code from there before the domain was registered.

```
Your files took code from these domains before somebody registered them:
  acme-cdn.com  web/index.html:26
      Somebody registered acme-cdn.com on 3 June 2025, after your files had it.
It can be the same people, who let it go and took it back, and that cannot be seen from outside. If
you know whose it is, use --accept. If not, take the address out.
```

It needs the history of the project, and only looks at the domains that you take code from. It uses the day of the registration, and
not the one of a renewal, which some registries, such as the one of `.gov`, call another registration. The registries of `.ai` and
`.ml` once changed their system and gave the same day to all the domains that they had (15 and 16 December 2017, and 17 July 2023).
That day says nothing, so depquiet says nothing about it. The one of `.no` gives a new day to a domain that goes from one organisation
to another, as in a merger, so depquiet does not use its days.

Some registries of countries have no public service that depquiet can ask (`.cn`, `.it`, `.jp`, `.ru`...). When DNS does not know such
a domain either, the report names it at the end, for you to look. That does not change the exit code.

Others only tell about a part of what they have: the one of `.uk` answers "not found" about its universities. So "not found" is
not enough: depquiet asks DNS too, and says that nobody has a domain only when DNS does not know it either.

### The domains of Go modules

The name of a Go module is an address. For `go.acme-old.dev/print`, Go asks `go.acme-old.dev` where the code is. When nobody renews
that domain, nothing breaks: the mirror of Go keeps the releases that somebody asked for before. So nobody notices, and whoever
registers it next can publish the next release.

```
These modules of Go have a domain that is free, that expired, or that is newer than them:
  go.acme-old.dev/print v0.9.2  go.mod:12
      Somebody registered acme-old.dev on 14 March 2025, and the release that you use is older (10
      February 2020). It can be the same people, who let it go and took it back, and that cannot be
      seen from outside.
The name of a Go module is an address, and Go asks it where the code is. What you use today is safe:
the mirror of Go keeps it, and go.sum has its hash. The next release is not. Whoever has the domain
can publish one, and `go get -u` and the bots that send updates take it without a warning. Look
whether the authors have a new name for it, or write a `replace` with the repository where the code
is. If you know whose the domain is, use --accept.
```

The way out that always works is the repository, if it is still there: `replace go.acme-old.dev/print => github.com/acme-old/print
v0.9.2`. Then Go never asks that domain. depquiet knows it, and stops saying it.

It reads every `go.mod` of the project, with the modules that your modules bring, which are there too since Go 1.17. For each domain it
asks DNS and its registry. When the domain was registered after September 2019, when the mirror of Go began, it also asks
`proxy.golang.org` for the day of the release that you use, as `go` does. Modules that match `GOPRIVATE`, `GONOPROXY` or `GONOSUMDB`, also
the ones that you wrote with `go env -w`, are not told to anybody.

## Your packages that are not published yet

A new package is in your repository long before its first release, with its name. Whoever reads it can take that name on PyPI or
npm. You find out the day of the release, when the upload fails. And if one of your packages that people already install asks for
the new one, its next release sends them to a stranger.

```
Your project makes these packages, and they are not on PyPI yet:
  acme-office-fast  packages/fast/pyproject.toml
      Nobody has that name on PyPI. acme-office asks for it, so its next release sends people there.
Whoever reads your repository can take a name before you do, and a pending publisher of PyPI does
not keep it. Publish a first version soon. If a package is not for PyPI, say so with the classifier
"Private :: Do Not Upload".
```

Setting up the release does not keep the name:

- PyPI's documentation says that a pending publisher
  [does not reserve it](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) until it is used.
- npm only sets up trusted publishing for [a package that is there](https://docs.npmjs.com/cli/v11/commands/npm-trust), so
  somebody has to publish the first version by hand.

Most of the packages in a repository are never published (examples, fixtures, applications), and few of them say so. That is why
it only reports one when another package of the same repository is on that registry, and it

- says that it comes from this repository (`repository` in `package.json`, `project.urls` in `pyproject.toml`) or has a
  `publishConfig`, and in Python also has classifiers;
- or, in Python, is in what a package of yours that is on PyPI asks for, except in its dependency groups.

It leaves out the ones that say that they are private (`"private": true`, `Private :: Do Not Upload`, `package = false` in uv,
`package-mode = false` in Poetry), the extensions of VS Code, and the folders of tests, documents, examples and templates.

This does not change the exit code, because nobody asks for the name yet. When one of your documents already says to install it,
it is reported there, and the exit code is `1`.

When somebody has the name on PyPI without a release, the report says so. PyPI does not tell who it is: look whether it is you.

## The names of your packages without the scope

`@acme/tool` can only be published by acme. `tool` can belong to anybody, and it is what a person or a coding agent installs when
they forget the scope. Your documents can be right and it happens all the same. Whoever goes after the users of a company takes
these names, and also the ones of its programs: `npx acme-run` asks npm for `acme-run` where `@acme/kit` is not installed.

npm lists the packages of a scope, so this needs no repository:

```bash
uvx depquiet names --scope @acme
```

```
These are names of @acme without the scope, and they were malware:
  acme-wallet  @acme/acme-wallet
      It is listed as malware (MAL-2026-0000). Its first release was of 3 June 2026, and npm has the
      name since 4 June 2026.

These too, and somebody took them, without the scope, after the package was there:
  acme-run  a program of @acme/kit
      Somebody has it since 3 June 2026 (somebody). It says: "A small test package." It runs something
      when it is installed.
Most of the time that is a project with the same name, or somebody who protects it. Look at each
one, and use --accept for the ones that are fine. Do not install one to see what it does.

12 names that nobody has, and that anybody could take. They are not listed here, because a log can
be public: --json has them. npm does not allow to take names only to keep them, so ask its support
for the ones that worry you, and write the whole name in your documents.
Older than the package, and of other people: kit, tool.
Looked at 16 names of 14 packages of @acme. Nothing was installed or run.
```

- A name is reported when its first release came **after** the one of your package, and it is not yours: neither the accounts nor
  the owner of the repository are the ones of any package of the scope.
- It is a question, not an accusation: a project can have the same name by chance. Look first at the ones that are new, that say
  nothing about themselves, or that run something when they are installed.
- The exit code is `1` when there is one that you did not `--accept`. Once a week in CI, it tells you in the first days:
  `depquiet names --scope @acme --accept kit`.
- It makes one or two questions for each package. For a scope with thousands of packages it takes some minutes.

If one looks bad, do not install it. Tell npm: its page has a button called **Report malware**.

## Your list of plugins

Does your program install plugins, themes or extensions from a list of repositories of GitHub? Then each address of that list has
the trust of your program. When the author of a plugin changes the name of the account, the entry goes on working and nobody looks
at it. Whoever registers the old name and makes a repository called the same is in your list, and gets the people who install that
plugin, and often the ones who already have it, with the next update.

```bash
uvx depquiet names --catalog plugins.json
uvx depquiet names --catalog plugins/      # every file of a folder
```

```
plugins.json: the account of 2 of its repositories is not on GitHub:
  acme-dev/tool  line 120
      GitHub sends it to acme/tool today.
  acme-labs/theme  line 304
      There is no such repository either.
Whoever registers one of these accounts and makes a repository with that name is in your list, and
gets the people who install from it. Write the new address, or take the entry out. GitHub keeps some
old addresses from being used again, and that cannot be seen from outside.

1840 repositories, and asked GitHub about 1102 accounts. Nothing was downloaded or run.
```

### Write the new addresses

```bash
uvx depquiet names --catalog plugins.json --fix
```

```
Wrote the new address of 1 repository in plugins.json. Look at the change with git diff.
Left for you:
  acme-labs/theme  line 304
      It leads nowhere. Take it out, or look for where its author has the code now.
Look also at:
  acme-dev.github.io  line 126
      This page is of the old account, and GitHub does not send it to the new one.
```

It writes where GitHub sends each old address today, in every place of the list that has it, and changes nothing else. GitHub only
does that when the owner of a repository gave it a new name or moved it, so its owner chose the new address. It takes nothing
out: what leads nowhere is for you. When the list already had the new address in another entry, it says that too, because then one
of the two is enough. Look at the change before you publish it, and do both things soon: in a public repository, the change tells
everybody which names were free.

`depquiet names --fix`, without `--catalog`, does the same in the files of a project: it writes the new address in the lines that the
report names.

### What it reads

It reads every address of GitHub in the file, in any format, and in JSON also `"repo": "acme/tool"` and a list such as
`["acme/tool", "acme/other"]`. The exit codes are the ones [below](#options-and-exit-codes).

Give it a token of yours when the list is long. With one it asks the API of GitHub about 200 accounts at a time, and the token needs
no permission. It is sent only to `api.github.com`.

```bash
GITHUB_TOKEN=$(gh auth token) uvx depquiet names --catalog plugins.json
```

Without a token it asks the server of the downloads whether each repository is still where the list says, which takes about 3
minutes for 4,000 accounts, and then asks for the picture of each account that is left. GitHub answers only some tens of those
questions to a connection before it stops for a while. Then depquiet says which accounts it could not check, and the exit code is 2.

- Run it on your computer or in a private repository first: the log of a public CI tells everybody which accounts are free.
- Run it in the git repository of the list, with its whole history. Then it also says which accounts somebody made
  [after you had their address](#accounts-of-github-that-are-newer-than-your-files).
- A free name can also go to somebody who gives it to an older account, and then no date says it. To be safe from that too, keep the
  [number of each repository](https://docs.github.com/en/rest/repos/repos#get-a-repository) (`id`) in the list, and compare it
  before you take a new release. A commit is safe as well.

## The code of your packages

```bash
uvx depquiet names --installed
```

```
The code of your packages has addresses of GitHub whose account is not there:
  acme-dev/tool  acme-loader 2.1.0: lib/install.js:24
      GitHub sends it to acme/tool today, until somebody registers acme-dev.
This does not say whether your project runs those lines: look at them. ...
Read the code of 649 packages (649 of npm): 4 addresses of GitHub, and asked it about 4 accounts.
```

Some packages download a program when they are installed, or the first time that you use them. When their authors change the name
of their account, the releases that you have go on with the old address. This looks at the packages that are installed in the
project, and not at your files: every `node_modules`, also the ones of pnpm, and the virtual environment (`.venv`, `venv` or
`env`). You can also give it one folder: `depquiet names --installed path/to/site-packages`.

It reads the same as [in the code of a program](#in-the-code-of-a-program), as texts: nothing is installed or run. It leaves out
documents, types, tests, lines that are only a comment, and in each `package.json` what only its authors use, such as
`devDependencies`. It cannot tell whether your project ever gets to that line, so look at it before you write to anybody.

## What to do

- **A dependency asks for it.** Tell its maintainers. Until they fix it, ask for the version that you need
  (`acme-office[slides]>=3`): then the installation fails, and you do not get an old release without knowing.
- **It comes from your own index.** Do not let PyPI take part. In pip, use `--index-url` with an index that has everything,
  not `--extra-index-url`. In uv, name the index in `tool.uv.sources` and give it `explicit = true`. In Poetry, give the
  dependency its `source`.
- **Your package on PyPI asks for it.** Publish what is missing, or take it out of the extras. What is only for you can go in a
  dependency group, which is not published.
- **A command or a message is wrong.** Correct the name.
- **A message names a package that only your company has.** Take the name on PyPI with an empty package and a low version, or say
  in the message where to get it.
- **A range brings malware.** Ask for exactly a version that has no record, write the lockfile again, and look in it for the bad one.
  If it was installed somewhere, treat that computer as compromised.
- **A command has the right name, but the package is not published.** Publish it, or register the name before you write it in a
  document. If the program is part of another package, name that one: `npx --package=@acme/cli acme-tool`,
  `uvx --from acme-cli acme-tool`.
- **A new package of yours is not published yet.** Publish a first version that works, even if it is small, as soon as its code is
  public. npm and PyPI do not allow empty packages that are only there to hold a name.
- **An optional part of a package is not there.** Tell its maintainers in private. Until they publish it, `npm install
  --omit=optional` leaves out all the optional ones, if you do not need any.
- **It is almost empty.** If it was only on your own index, treat it as one that PyPI does not have: do not let PyPI take part. If
  a dependency asks for it, tell its maintainers in private, since they may not know that somebody has it.
- **Somebody took it after you.** Do not install it to see what it does. Take the name out of your files, or write there where the
  real one is (`acme-tool @ git+https://...`). Then write to [PyPI's security team](https://pypi.org/security/) in private, with
  the date of your guide and the one of the package.

- **An account of GitHub is not there.** Write the new address, or let `depquiet names --fix` write it, and put a whole commit
  after it: `git+https://github.com/acme/tool@` and the 40 letters and numbers. For a file that a program downloads, write its sha256 next to the address and compare it before you
  use the file. If the account is yours and you changed its name, take the old one again, for example as an
  organization, and make no repository there: the old addresses go on working. If it is in somebody else's project, tell them in
  private.
- **An account of GitHub is newer than your file.** Write the new address, and a whole commit after it. If the account leads
  nowhere else, do not install what is there now to see what it is. When you know that the same people have it, use `--accept`.
- **Nobody has a domain that you use.** If it was yours, register it again, today, and keep it: old versions of your program and old
  guides will ask for it for years. You do not have to put anything there. If it was of somebody else, take the address out, and
  write to them in private. Do not say in an open issue that the domain is free.
- **A domain expired and is not free yet.** Its owner can get it back at the company where it was registered. If that is you, do it
  now: after some weeks it is for whoever comes first, and some companies only wait for that.
- **An action of your workflows is at an old address.** Write the new one, and then `gh actions-lock` writes the
  [lock file](https://docs.github.com/en/actions/how-tos/secure-your-work/lock-workflow-dependencies), so that it does not happen
  again.
- **It was malware.** Correct the name today: npm keeps the old one, so you can do it in public. Then look for the old package where
  people followed your files in those days: `npm ls acme-deploy`, the lockfiles, `~/.npm/_npx`, the logs of the CI. If it was
  installed, take the secrets of that computer as known, and change them.

Do not register a name that is not yours, not even to protect it: a researcher who did it to prove the point
[lost his PyPI account](https://sensepost.com/blog/2025/depscanner-find-orphaned-packages-before-the-bad-guys-do/). If the
name is in somebody else's package, write to them and to [PyPI's security team](https://pypi.org/security/) in private: an
open issue tells everybody which name is free.

## Options and exit codes

```bash
depquiet names                       # this project
depquiet names ../other --exclude 'docs/*'
depquiet names --accept acme-print   # you know whose it is
depquiet names --accept acme/tool    # the same for a repository of GitHub
depquiet names --accept acme.dev     # and for a domain
depquiet names --json                # every name, also where the report says "and 5 more"
depquiet names --scope @acme         # no project: the names of the packages of @acme without the scope
depquiet names --catalog plugins.json  # no project: the accounts of a list of repositories
depquiet names --installed           # not your files: the code of the packages that are installed
depquiet names --fix                 # write the new addresses of GitHub in your files, or with --catalog in the list
```

`--fix` only writes addresses of GitHub that have a new one. The exit code is then about what is left.

`--exclude` is for the files with install commands. It can be repeated, and `--accept` too.

| Exit code | |
|:--|:--|
| `0` | PyPI and npm have every name that you ask for, none of the packages is almost empty, was taken after you or is malware, every account of GitHub is there and is older than its address in your files, and somebody has every domain that you take code from or ask |
| `1` | there is one that they do not have, that is almost empty, that somebody took after you, that npm took away as malware, or that brings malware today, an address of GitHub whose account is not there or is newer than your file, or a domain that nobody has, that expired, or that was registered after your file had it, or after the release of the Go module that you use |
| `2` | none among those that it could check, and there is something that it could not: there was no answer about a name, git, GitHub, OSV.dev, DNS, the registry of a domain or the mirror of Go did not answer, a file cannot be read, or there is nothing to look at |

What it could not check is listed as `NOT CHECKED`.

## A version that nobody can publish

PyPI takes no version with a `+`, such as `1.2+ab12`. So when that is the only version that is asked for, nobody can put it there, and
the report says so. What asks for it cannot be installed from PyPI alone either, and that is why it is still there. If your files
name another index for it, it is not reported.

## What it does not see

- PyPI and npm block some names, and from outside a blocked name looks like one that nobody has. depquiet only knows some
  cases, and says so: the names of Python's own modules, and the ones that are too similar to a package that exists (another
  hyphen, and on PyPI `l` or `1` instead of `i` too). On npm `acme-tool` is also too similar to `@acme/tool`: that is how it
  [answered commitlint](https://github.com/conventional-changelog/commitlint/pull/5260) in December 2026. npm does not say
  everything that it compares, so take these as very probable, and not as a promise.
- A release that only has source code often does not say what it asks for. Those are listed.
- The settings of your computer, such as `pip.conf` or `UV_INDEX_URL`. If a name comes from an index that only they know, it is
  reported as one that PyPI does not have, which is true.
- Conda's files, a `Pipfile`, and what a `setup.py` computes.
- The older release that it names is the newest that does not ask for the missing name. pip and uv can go further back for other
  reasons.
- The other dependencies of the packages of npm. When one of them is not there, npm fails and says which one. And the malware that
  a dependency of your dependencies would bring: write the lockfile without running anything (`npm install --package-lock-only
  --ignore-scripts`), and run `depquiet` on it.
- For the malware of the next install: the versions in pnpm's catalogs, the ranges of a version before its release
  (`^1.0.0-beta.1`), what `npx` runs, and malware that nobody has reported yet.
- The lockfiles of pnpm, Yarn and Bun. With those, it only looks at the optional parts of the packages in your `package.json`.
- For GitHub: an address with a variable that the program computes or reads from a file, a function that another file calls,
  `"acme/tool"` without `github:` in a `package.json`, submodules, the modules in a `go.mod`, a page with
  a domain of its own, and GitLab and the others. A command in a list when its first words are in another file. And not a folder
  such as `dist`.
- For domains: a host that is gone when its domain is not (`old.acme.dev`), whether somebody else has it now, and the storage of a cloud
  (`acme.s3.amazonaws.com`). An address in parts, or with a variable in the host. What the code of your installed packages asks. A
  domain that the registry keeps for itself looks like one that nobody has. And a comment, also the one at the top of a script
  that says how to run it.
- For Go modules: a release that the new owner of the domain made, if you use it already. The `replace` lines of a `go.work`, and the
  modules that are only in a `go.sum`. And whether the domain still sends to the same repository, because it opens no page of it.
- For the code of your packages: the ones that are not installed in the project, the ones of Yarn's Plug'n'Play, which are in zip
  files, compiled programs, and whether somebody took the name of an account after the release of a package.
- An account of GitHub that got the name later but is older than your file: somebody can give a free name to an account that they
  already have. And, without a token, a repository that somebody made again at the same address.
- Names that only show where the real one goes, such as `my-package`, are not reported when nobody has them. On npm they are, when
  somebody took them after your files or they were malware. On PyPI they are left out.
- A new package of yours, when no other package of the repository is on that registry, or when it says nothing of where it comes
  from. The ones that only have a `setup.py` or a `setup.cfg` are only seen when another one of yours asks for them.
- `--fix` does not write an address that is in parts, such as `owner: acme-dev` and `repo: tool` in two lines, nor in a file that is
  a link to another one or that is not in UTF-8. It says so.
- The almost empty packages are only looked for on PyPI. The names that somebody took after you, on npm, are not looked for among
  the packages with a very long history, which have hundreds of releases.
- PyPI does not say from when to when somebody had a name that it removed. There the report only has the record of the malware.
- A name that somebody took more than a year ago, if there is something inside the package, one that is in a command of more than
  one line, or a file that was renamed: git then only knows since when it has its new name.

## Other tools

[Safe Chain](https://github.com/AikidoSec/safe-chain) stands between you and npm, pip and others, and stops malware while you
install. It also sees the dependencies of your dependencies, on the computers that have it. depquiet reads your files, and
needs nothing installed.

These look at the names in your own files, some of them for npm too: [confused](https://github.com/visma-prodsec/confused),
[DustiLock](https://github.com/Checkmarx/dustilock), [Confusion Hunter](https://pypi.org/project/confusion-hunter/) and
[ghostpkg](https://pypi.org/project/ghostpkg/), which also reads the commands in your `README.md` and is made for the names that an
AI invents. For npm, [snync](https://github.com/snyk-labs/snync) looks at the direct dependencies of your `package.json`, and
compares the day that each one entered the file with the day that the package was made; and
[slopcheck](https://www.npmjs.com/package/slopcheck) reads the commands in your documents and settings.
[Depscanner](https://sensepost.com/blog/2025/depscanner-find-orphaned-packages-before-the-bad-guys-do/) does it with the
repositories of an organization. I found none that also reads what your dependencies ask for, what your own release on PyPI
sends its users to, or what an MCP configuration starts. If you know one, [tell me](https://github.com/samuelrojas-dev/depquiet/issues) and I will name it here.

For the accounts of GitHub, [ChainJacking](https://github.com/checkmarx/chainjacking) and
[gobelin](https://github.com/boost-rnd/gobelin) look at the modules of Go. For the actions of your workflows,
[octoscan](https://github.com/synacktiv/octoscan) and
[github-actions-scanner](https://github.com/snyk-labs/github-actions-scanner) say when the account is not there. They look at much
more in a workflow than depquiet, which looks at the rest of the files too. GitHub explains the problem, which is known as
repo-jacking, [in its blog](https://github.blog/security/supply-chain-security/how-to-stay-safe-from-repo-jacking/).

For the skills of coding agents, Bloom Security looked at about 1.5 million of them in December 2026 and calls the problem *skill
rotsquatting*: [its data is public](https://github.com/bloom-security/project-dibs), with the packages, the accounts of GitHub and
the domains. It is a list of what they found, and depquiet looks at your own files today.

CloudSEK looked at [every package of npm](https://cloudsek.com/blog/namesake-npm-3852-unclaimed-package-names-supply-chain-risk) and
found 3,852 such names (December 2026). Dmitry Protsenko counted
[the names that were deleted from PyPI](https://dev.to/protsenko/revival-hijacking-how-deleted-pypi-packages-become-threats-13jk)
and that anybody could take (2025).
