# A git hook can put an old version of your project in the commit

You run `git commit -a`. The hook says yes, git says yes, and the commit does not have your change: it has the
files of an older release, and everything that came after it is deleted. One line in the hook is enough, with only
git:

```sh
git worktree add --detach "$(mktemp -d)/old" v1
```

This came up while testing depquiet in a hook. It was checked on 24 December 2026 on Linux, Windows and macOS, and
with git 2.98.0, the newest release. [`reproduce.sh`](reproduce.sh) shows it in a temporary folder:

```
$ sh reproduce.sh
git version 2.98.0

1. The hook takes the release v1 to a temporary folder, to compare it. Then: git commit -a
   git commit ended with 0. This is in the commit "three: change a.txt":
 b.txt | 1 -
 1 file changed, 1 deletion(-)
```

**Results**

- **14 of the 26 tools tested do it too**, npm, Yarn, pip and OpenTofu among them. When a hook takes an older
  release of the same project from git with one of those, `git commit -a` ends well and the commit is wrong.
- When they take somebody else's package, the commit fails: `error: invalid object ... Error building trees`.
- In a linked worktree, a hook that runs `git init` in a temporary folder puts the **main** worktree out of
  service. Go, kustomize, Meson and GitPython do it.
- The files in your folder are not touched. What is wrong is the commit.

## Why

Git tells a hook which repository it is in, with variables such as `GIT_INDEX_FILE` and `GIT_DIR`. All that the
hook starts receives them, and git obeys them in any folder.

- `git commit -a` and `git commit FILE` prepare the commit in a temporary index, and `GIT_INDEX_FILE` is its
  path. A `git clone` or a `git worktree add` in the hook writes the list of its own files **there**, and git makes
  the commit from that list. With a plain `git commit` the path is `.git/index`, which is a different file in each
  folder: the clone of a hook works, and the hook looks fine.
- In a linked worktree, `GIT_DIR` is the path of the real repository. There `git init`, in any folder, works on
  that one, and writes `core.bare = true` in the settings that all its worktrees share. The main one then says
  `fatal: this operation must be run in a work tree`. It happened in the nine hooks tried, `pre-push` and
  `post-checkout` among them.

[githooks(5)](https://git-scm.com/docs/githooks) does say that a hook should clear these variables before it uses
git in another repository or worktree. Nothing warns when it does not.

## If you write a hook

Make this its first line:

```sh
unset $(git rev-parse --local-env-vars)
```

If the hook has to read what is staged, with `git diff --cached` for example, do that part first: with
`git commit -a`, only that temporary index has it.

If your tool runs git in a repository of its own, start git without those variables. depquiet does it since
0.118.1.

To repair a main worktree that does not work: `git config core.bare false`. To repair a wrong commit:
`git reset HEAD~1`, and commit again.

## The tools

[`survey.py`](survey.py) makes a project, puts the tool in a real `pre-commit` hook that always says yes, and
compares the commit with the right one. All the results are in [`results.csv`](results.csv). They are the same
with git 2.43.0 and with git 2.98.0.

| | `git commit -a` | The same, with an older release of the project itself | In a linked worktree |
|---|---|---|---|
| `git worktree add`, griffe 2.5.0 (`griffe check`) | **wrong commit**: an empty one | **wrong commit** | **wrong commit**: an empty one |
| `git clone`, npm 10.9.9 and 12.2.3, Yarn 1.22.22 and 4.19.0, pip 26.3.1, Pipenv 2026.15.0, PDM 2.30.0, Poetry 2.5.3 with `system-git-client`, Bundler 4.1.4, OpenTofu 1.13.13, dbt 1.12.8, ansible-core 2.22.1 (`ansible-galaxy`), Copier 9.19.2, Cookiecutter 2.7.1, GitPython 3.2.1 (`clone_from`) | the commit fails | **wrong commit** | the commit fails, and what was staged is lost |
| `git init`, Go 1.24.7 without a proxy, GitPython (`Repo.init`) | right | right | **the main worktree does not work** |
| kustomize 5.8.3, Meson 1.13.1 (`wrap-git`) | the tool fails | the tool fails | **the main worktree does not work** |
| CMake 4.5.1 (`FetchContent`) | right | right | the tool fails |
| Composer 2.11.4 with `--prefer-source` | the tool fails | the tool fails | the tool fails |
| pnpm 12.30.1, Bun 1.5.0, uv 0.14.0, Cargo 1.97.0, Poetry, pre-commit 4.7.0, lefthook 2.3.3 (`remotes`), simple-git 4.3.0 | right | right | right |

- With a plain `git commit` in the main worktree everything is right, or the tool fails: `git worktree add`,
  griffe, Copier and Composer do.
- In a linked worktree, `pdm lock` also moves your branch to the history of the package (`git reflog` has the
  way back), and Copier writes `core.hooksPath = /dev/null` in your settings, which turns off your hooks.
- npm 12 takes packages from git only with `--allow-git`.
- pip and Bundler clear `GIT_DIR` and `GIT_WORK_TREE`, and not `GIT_INDEX_FILE`.

**When does a hook take an older release of the same project?** When it compares with it, as `griffe check` does:
it says whether your change breaks the API of your last release. Also when a repository of infrastructure uses its
own module at a tag. With the hook `tofu init && tofu validate`, OpenTofu said "The configuration is valid", and
the commit deleted the newest module.

**The tools that run the hooks.** [husky](https://github.com/typicode/husky) 9.1.7 and
[lefthook](https://github.com/evilmartians/lefthook) 2.3.3 pass the variables on, and the commit was wrong.
[pre-commit](https://pre-commit.com) 4.7.0 also does, but it sees that the files changed, and stops the commit.

## Two lines in git

`git worktree add` gives its own `GIT_DIR` and `GIT_WORK_TREE` to the `git reset` that takes the files out, and
leaves the index of the caller. As an experiment, two lines were added to git 2.98.0: one drops `GIT_INDEX_FILE`
there, and the other one does it at the start of `git clone`.

| Of the 148 commits of the survey | git 2.98.0 | With the two lines |
|---|---|---|
| Wrong, and nobody says so | 23 | 4 |
| They fail | 34 | 7 |

Git's own tests pass with them: 961 of the 1,063 files were run, and the ones for HTTP, Subversion, CVS, Perforce
and gitweb were not. One test fails, with the two lines and without them, because it was run as root. The 4 commits
that are wrong are from PDM, Bundler, dbt and Composer (which failed before): they run more git commands in their
clone. So hooks and tools have to clear the variables anyway.

## What was known

The rule is in git's documentation, and many projects have found a part of this in their own tool.
[pre-commit](https://github.com/pre-commit/pre-commit/blob/main/pre_commit/git.py) has cleared the variables for
years, and explains why in a comment. The wrong commit with `git worktree add` is in
[Aburi](https://github.com/kage1020/Aburi/issues/372) and
[studiq](https://github.com/logyQT/studiq/pull/1572), and the main worktree in
[Go](https://github.com/golang/go/issues/82760). [gitoxide](https://github.com/GitoxideLabs/gitoxide/pull/3035)
decided that its clone ignores them, unlike git's. What seems to be new here is the comparison of the tools, the
reproduction with only git, and the two lines. No report to git itself was found, but its mailing list was not
searched.

## What it does not tell

- **How often it happens.** Nobody was counted. It takes `git commit -a` or a linked worktree, and a hook that
  takes something from git.
- **Other systems.** The tools were run on Linux only. `reproduce.sh` gives the same on Linux (git 2.43.0, 2.56.1
  and 2.98.0), and on Windows and macOS (git 2.56.1).
- **Terraform** was not tested, only OpenTofu.
- **Go 1.24.7 and Cargo 1.97.0** are not the newest. All the other tools are, on that day.
- **Each tool was tried with one command**, the one in `survey.py`.
