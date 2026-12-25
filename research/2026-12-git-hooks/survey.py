"""Runs tools from a real pre-commit hook, and looks at the commit that comes out.

    python survey.py WORK_FOLDER [--git FOLDER] [NAME ...]

The tools come from PATH: yarn-1, yarn-4 and npm-10 are those versions of Yarn and npm, and "node"
has to find simple-git. A tool that is not there gets the exit code 127. Each one takes a small
library from a git server that this script starts, on this computer only (Go takes a real one).
Every commit changes one file, mine.txt, and its hook always says yes. Four of them:

    commit      git commit
    commit -a   git commit -a
    linked      git commit, in a linked worktree
    own         git commit -a, and what the tool takes is an older release of this same project

--git takes the folder of another git: one that was built and not installed.
"""

from __future__ import annotations

import argparse
import csv
import os
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

WHERE = ("commit", "commit -a", "linked", "own")

# One library for all the tools.
LIBRARY = {
    "package.json": '{"name": "dep", "version": "1.0.0", "main": "index.js"}\n',
    "index.js": "module.exports = 1\n",
    "pyproject.toml": (
        '[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n'
        '[project]\nname = "dep"\nversion = "1.0.0"\n[tool.setuptools]\npy-modules = ["dep"]\n'
    ),
    "dep.py": "x = 1\n",
    "Cargo.toml": '[package]\nname = "dep"\nversion = "1.0.0"\n[lib]\npath = "lib.rs"\n',
    "lib.rs": "pub fn x() {}\n",
    "composer.json": '{"name": "me/dep", "version": "1.0.0"}\n',
    "dep.gemspec": (
        'Gem::Specification.new do |s|\n  s.name = "dep"\n  s.version = "1.0.0"\n'
        '  s.summary = "x"\n  s.authors = ["x"]\n  s.files = ["dep.rb"]\nend\n'
    ),
    "dep.rb": "X = 1\n",
    "main.tf": 'variable "x" {\n  default = 1\n}\n',
    "kustomization.yaml": "resources:\n- cm.yaml\n",
    "cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n",
    "meson.build": "project('dep')\ndep_dep = declare_dependency()\n",
    "CMakeLists.txt": "cmake_minimum_required(VERSION 3.20)\nproject(dep NONE)\n",
    "galaxy.yml": "namespace: me\nname: dep\nversion: 1.0.0\nreadme: README.md\nauthors: [x]\n",
    "meta/main.yml": "galaxy_info:\n  author: x\n  description: x\n  license: MIT\n",
    "README.md": "x\n",
    "dbt_project.yml": "name: dep\nversion: '1.0.0'\nconfig-version: 2\nprofile: x\n",
    ".pre-commit-hooks.yaml": (
        "- id: hello\n  name: hello\n  entry: echo hello\n  language: system\n"
        "  pass_filenames: false\n  always_run: true\n"
    ),
    "lefthook-remote.yml": "pre-commit:\n  jobs:\n    - run: echo from-remote\n",
    "cookiecutter.json": '{"cookiecutter_name": "x"}\n',
    "{{cookiecutter.cookiecutter_name}}/a.txt": "hi\n",
    "copier.yml": "_subdirectory: template\nq:\n  type: str\n  default: x\n",
    "template/a.txt": "hi\n",
}


def tools(url: str, sha: str) -> dict[str, tuple[dict[str, str], str]]:
    """Name: the files that it needs in the project, and the command of the hook."""
    nothing = {"a.txt": "a"}
    last = "$(git describe --tags --abbrev=0 2>/dev/null || echo HEAD)"  # the last release
    package = (
        '{"name": "app", "version": "1.0.0", "private": true, "dependencies": {"dep": "%s"}}\n'
    )
    node = {"package.json": package % f"git+{url}#{sha}"}
    python = {
        "pyproject.toml": (
            '[project]\nname = "app"\nversion = "1"\nrequires-python = ">=3.12"\n'
            f'dependencies = ["dep @ git+{url}@{sha}"]\n'
        )
    }
    requirements = {"requirements.txt": f"dep @ git+{url}@{sha}\n"}
    cargo = {
        "Cargo.toml": (
            '[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n[dependencies]\n'
            f'dep = {{ git = "{url}", rev = "{sha}" }}\n'
        ),
        "src/main.rs": "fn main() {}\n",
    }
    composer = {
        "composer.json": (
            '{"name": "me/app", "config": {"secure-http": false}, "minimum-stability": "dev",'
            f' "repositories": [{{"type": "vcs", "url": "{url}"}}, {{"packagist.org": false}}],'
            ' "require": {"me/dep": "dev-main"}}\n'
        )
    }
    return {
        "nothing": (nothing, "true"),
        "git init": (nothing, "git init -q $(mktemp -d)"),
        "git clone": (nothing, f"git clone -q -b v1.1.0 {url} $HOME/old"),
        "git worktree add": (
            nothing,
            f"git worktree add -q --detach $HOME/old {last}",
        ),
        "griffe check": ({"dep.py": "x = 1\n"}, f"griffe check dep -s . --against {last}"),
        "npm": (node, "npm install --no-audit --no-fund --allow-git=all"),
        "npm 10": (node, "npm-10 install --no-audit --no-fund"),
        "pnpm": (node, "pnpm install --no-frozen-lockfile --store-dir $HOME/store"),
        "Yarn 1": (node, "yarn-1 install --non-interactive --cache-folder $HOME/yarn"),
        "Yarn 4": (
            {
                "package.json": package % f"git+{url}#commit={sha}",
                ".yarnrc.yml": (
                    "enableTelemetry: false\nnodeLinker: node-modules\nenableGlobalCache: false\n"
                    "enableImmutableInstalls: false\napprovedGitRepositories: ['**']\n"
                ),
                "yarn.lock": "",
            },
            "yarn-4 install",
        ),
        "Bun": (node, "BUN_INSTALL_CACHE_DIR=$HOME/bun bun install"),
        "pip": (requirements, "pip install --no-deps --target $HOME/x -r requirements.txt"),
        "uv pip": (requirements, "uv pip install --no-deps --target $HOME/x -r requirements.txt"),
        "uv lock": (python, "uv lock"),
        "Poetry": (python, "poetry lock"),
        "Poetry (system-git-client)": (python, "POETRY_SYSTEM_GIT_CLIENT=true poetry lock"),
        "PDM": (python, "pdm lock"),
        "Pipenv": (
            {"Pipfile": f'[packages]\ndep = {{git = "{url}", ref = "{sha}"}}\n'},
            "pipenv lock",
        ),
        "Cargo": (cargo, "cargo fetch"),
        "Cargo (git-fetch-with-cli)": (cargo, "CARGO_NET_GIT_FETCH_WITH_CLI=true cargo fetch"),
        "Go (GOPROXY=direct)": (
            {
                "go.mod": (
                    "module example.com/app\n\ngo 1.21\n\nrequire github.com/pkg/errors v0.9.1\n"
                ),
                "main.go": ('package main\n\nimport _ "github.com/pkg/errors"\n\nfunc main() {}\n'),
            },
            "GOPROXY=direct GONOSUMDB=* GOTOOLCHAIN=local go mod download github.com/pkg/errors",
        ),
        "Bundler": (
            {"Gemfile": f'gem "dep", git: "{url}", ref: "{sha}"\n'},
            "BUNDLE_PATH=$HOME/bundle bundle lock",
        ),
        "Composer (--prefer-source)": (
            composer,
            "composer update --no-interaction --prefer-source",
        ),
        "OpenTofu": (
            {"main.tf": f'module "dep" {{\n  source = "git::{url}?ref={sha}"\n}}\n'},
            "tofu init -backend=false",
        ),
        "kustomize": (
            {"kustomization.yaml": f"resources:\n- {url}?ref={sha}\n"},
            "kustomize build .",
        ),
        "CMake FetchContent": (
            {
                "CMakeLists.txt": (
                    "cmake_minimum_required(VERSION 3.24)\nproject(app NONE)\n"
                    f"include(FetchContent)\nFetchContent_Declare(dep GIT_REPOSITORY {url} "
                    f"GIT_TAG {sha})\nFetchContent_MakeAvailable(dep)\n"
                )
            },
            "cmake -G Ninja -S . -B $HOME/build",
        ),
        "Meson (wrap-git)": (
            {
                "meson.build": "project('app')\nsubproject('dep')\n",
                "subprojects/dep.wrap": f"[wrap-git]\nurl = {url}\nrevision = {sha}\ndepth = 1\n",
            },
            "meson subprojects download",
        ),
        "dbt": (
            {
                "dbt_project.yml": (
                    "name: app\nversion: '1.0.0'\nconfig-version: 2\nprofile: app\n"
                ),
                "packages.yml": f'packages:\n- git: "{url}"\n  revision: {sha}\n',
            },
            "dbt deps --profiles-dir .",
        ),
        "ansible-galaxy collection": (
            {"requirements.yml": (f"collections:\n- name: {url}\n  type: git\n  version: {sha}\n")},
            "ansible-galaxy collection install -r requirements.yml -p $HOME/c",
        ),
        "ansible-galaxy role": (
            {
                "requirements.yml": (
                    f"roles:\n- src: {url}\n  scm: git\n  version: {sha}\n  name: dep\n"
                )
            },
            "ansible-galaxy role install -r requirements.yml -p $HOME/r",
        ),
        "pre-commit": (
            {
                ".pre-commit-config.yaml": (
                    f"repos:\n- repo: {url}\n  rev: {sha}\n  hooks:\n  - id: hello\n"
                )
            },
            "pre-commit run --all-files",
        ),
        "lefthook (remotes)": (
            {
                "lefthook.yml": (
                    f"remotes:\n  - git_url: {url}\n    ref: v1.1.0\n"
                    "    configs: [lefthook-remote.yml]\n"
                )
            },
            "lefthook run pre-commit --force",
        ),
        "Copier": (
            nothing,
            f"copier copy --defaults --trust --vcs-ref v1.1.0 git+{url} $HOME/out",
        ),
        "Cookiecutter": (
            nothing,
            f"cookiecutter --no-input -o $HOME/out {url} --checkout v1.1.0",
        ),
        "GitPython init": (nothing, "python -c \"import git; git.Repo.init('$HOME/r')\""),
        "GitPython clone_from": (
            nothing,
            f"python -c \"import git; git.Repo.clone_from('{url}', '$HOME/r')\"",
        ),
        "simple-git init": (
            nothing,
            "mkdir $HOME/r && node -e \"require('simple-git').simpleGit('$HOME/r').init()\"",
        ),
    }


class Server(BaseHTTPRequestHandler):
    """git http-backend."""

    protocol_version = "HTTP/1.1"
    root: Path

    def log_message(self, *_: object) -> None:
        pass

    def answer(self) -> None:
        path, _, query = self.path.partition("?")
        body = b""
        if self.headers.get("Transfer-Encoding") == "chunked":
            while size := int(self.rfile.readline().strip() or b"0", 16):
                body += self.rfile.read(size)
                self.rfile.readline()
            self.rfile.readline()
        else:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        env = {
            "PATH": os.defpath,
            "GIT_PROJECT_ROOT": str(self.root),
            "GIT_HTTP_EXPORT_ALL": "1",
            "GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "safe.directory",
            "GIT_CONFIG_VALUE_0": "*",
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "REQUEST_METHOD": self.command,
            "CONTENT_TYPE": self.headers.get("Content-Type", ""),
            "CONTENT_LENGTH": str(len(body)),
            "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""),
            "REMOTE_ADDR": "127.0.0.1",
        }
        out = subprocess.run(["git", "http-backend"], input=body, env=env, capture_output=True)
        head, _, data = out.stdout.partition(b"\r\n\r\n")
        headers = dict(line.split(": ", 1) for line in head.decode().split("\r\n") if line)
        self.send_response(int(headers.pop("Status", "200").split()[0]))
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_HEAD = answer


class Survey:
    def __init__(self, work: Path, git: str) -> None:
        self.work, self.remotes = work, work / "remotes"
        self.remotes.mkdir(parents=True, exist_ok=True)
        Server.root = self.remotes
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        if git:
            self.env |= {"PATH": f"{git}:{self.env['PATH']}", "GIT_EXEC_PATH": git}
        self.env |= {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": str(work / "gitconfig"),
            "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
            "NO_PROXY": "127.0.0.1",
            "no_proxy": "127.0.0.1",
            "CI": "1",
            "NO_COLOR": "1",
            "DO_NOT_TRACK": "1",
            "COMPOSER_ALLOW_SUPERUSER": "1",
        }
        (work / "gitconfig").write_text(
            "[user]\n\tname = me\n\temail = me@example.com\n[init]\n\tdefaultBranch = main\n"
            "[advice]\n\tdetachedHead = false\n"
        )
        shutil.rmtree(work / "dep", ignore_errors=True)
        self.library(work / "dep")
        self.publish(work / "dep", "dep")

    def git(self, folder: Path, *args: str) -> str:
        done = subprocess.run(
            ["git", *args], cwd=folder, env=self.env, capture_output=True, text=True, check=True
        )
        return done.stdout

    def works(self, folder: Path, *args: str) -> bool:
        return not subprocess.run(
            ["git", *args], cwd=folder, env=self.env, capture_output=True
        ).returncode

    def write(self, folder: Path, files: dict[str, str]) -> None:
        for name, text in files.items():
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_text(text)

    def library(self, folder: Path) -> None:
        """The library, with its release v1.1.0."""
        folder.mkdir(parents=True, exist_ok=True)
        self.git(folder, "init", "-q")
        self.write(folder, LIBRARY)
        self.git(folder, "add", "-A")
        self.git(folder, "commit", "-q", "-m", "release")
        self.git(folder, "tag", "v1.1.0")

    def publish(self, folder: Path, name: str) -> str:
        """Its address."""
        copy = self.remotes / f"{name}.git"
        shutil.rmtree(copy, ignore_errors=True)
        self.git(folder, "clone", "-q", "--mirror", ".", str(copy))
        for setting in ("uploadpack.allowAnySHA1InWant", "uploadpack.allowFilter"):
            self.git(copy, "config", setting, "true")
        return f"http://127.0.0.1:{self.server.server_port}/{name}.git"

    def files(self, folder: Path) -> dict[str, str]:
        """Path: blob, in the last commit."""
        lines = self.git(folder, "ls-tree", "-r", "HEAD").splitlines()
        return {name: meta.split()[2] for meta, name in (line.split("\t") for line in lines)}

    def index(self, folder: Path) -> dict[str, str]:
        lines = self.git(folder, "ls-files", "-s").splitlines()
        return {name: meta.split()[1] for meta, name in (line.split("\t") for line in lines)}

    def run(self, name: str, where: str) -> tuple[str, list[str], str]:
        """The exit code of the tool, what is wrong after the commit, and what the tool said."""
        folder = Path(tempfile.mkdtemp(prefix="run.", dir=self.work))
        main, linked, home = folder / "main", folder / "linked", folder / "home"
        home.mkdir()
        self.env |= {"HOME": str(home), "CARGO_HOME": str(home / ".cargo")}
        source, published = self.work / "dep", "dep"
        if where == "own":
            self.library(main)
            source, published = main, folder.name
        else:
            main.mkdir()
            self.git(main, "init", "-q")
        url = self.publish(source, published)
        files, command = tools(url, self.git(source, "rev-parse", "HEAD").strip())[name]
        self.write(main, {"mine.txt": "one\n", "new.txt": "not in the older release\n", **files})
        self.git(main, "add", "-A")
        self.git(main, "commit", "-q", "-m", "second")
        self.git(main, "worktree", "add", "-q", "../linked")
        said, code, config = folder / "said", folder / "code", main / ".git/config"
        hook = main / ".git/hooks/pre-commit"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(f"#!/bin/bash\n( {command} ) > {said} 2>&1 < /dev/null\necho $? > {code}\n")
        hook.chmod(0o755)

        here, other = (linked, main) if where == "linked" else (main, linked)
        settings, parent = config.read_text(), self.git(here, "rev-parse", "HEAD")
        self.write(here, {"mine.txt": "two\n"})
        right = {**self.files(here), "mine.txt": self.git(here, "hash-object", "mine.txt").strip()}
        staged = where in ("commit", "linked")
        if staged:
            self.git(here, "add", "mine.txt")
        done = self.works(here, "commit", "-q", *([] if staged else ["-a"]), "-m", "third")

        wrong = []
        if not done:
            wrong.append("the commit fails")
            if staged and self.index(here) != right:
                wrong.append("what was staged is lost")
        elif (got := self.files(here)) != right:
            lost, new = sorted(right.keys() - got.keys()), sorted(got.keys() - right.keys())
            old = "" if got.get("mine.txt") == right["mine.txt"] else ", without the change"
            wrong.append(f"WRONG COMMIT: -{len(lost)} +{len(new)} files{old}")
        if self.git(here, "rev-parse", "HEAD~1" if done else "HEAD") != parent:
            wrong.append("the branch is on other commits")
        if not self.works(other, "status"):
            wrong.append("the main worktree does not work")
        if more := [x.strip() for x in config.read_text().split("\n") if x not in settings]:
            wrong.append("settings: " + ", ".join(more))
        answer = code.read_text().strip(), wrong, said.read_text(errors="replace")
        subprocess.run(["chmod", "-R", "u+w", str(folder)], check=True)
        shutil.rmtree(folder)
        if published != "dep":
            shutil.rmtree(self.remotes / f"{published}.git")
        return answer


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("work", type=Path)
    parser.add_argument("names", nargs="*")
    parser.add_argument("--git", default="")
    args = parser.parse_args()
    survey = Survey(args.work.resolve(), args.git)
    version = survey.git(args.work, "--version").split()[2]
    rows = []
    for name in args.names or tools("", ""):
        for where in WHERE:
            code, wrong, said = survey.run(name, where)
            rows.append((version, name, where, code, "; ".join(wrong) or "right"))
            print(*rows[-1], sep=" | ", flush=True)
            if code != "0" and where == "commit":
                print("   ", said.strip()[-400:].replace("\n", "\n    "))
    with (args.work / f"results-{version}.csv").open("w", newline="") as file:
        csv.writer(file).writerows([("git", "tool", "commit", "exit code", "result"), *rows])


if __name__ == "__main__":
    main()
