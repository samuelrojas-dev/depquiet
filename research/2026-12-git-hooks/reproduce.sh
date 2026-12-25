#!/bin/sh
# What a git hook can do to its own repository, with nothing but git: sh reproduce.sh
# It works in a new temporary folder.
set -e
cd "$(mktemp -d)"
git init -q demo
cd demo
git config user.name demo
git config user.email demo@example.com
mkdir -p .git/hooks

hook() {
	printf '#!/bin/sh\n%s\n' "$1" > .git/hooks/pre-commit
	chmod +x .git/hooks/pre-commit
}

echo one > a.txt
git add a.txt
git commit -q -m "one"
git tag v1
echo two > b.txt
git add b.txt
git commit -q -m "two: add b.txt"

git --version
echo
echo "1. The hook takes the release v1 to a temporary folder, to compare it. Then: git commit -a"
hook 'git worktree add -q --detach "$(mktemp -d)/old" v1'
echo three >> a.txt
git commit -q -a -m "three: change a.txt"
echo "   git commit ended with $?. This is in the commit \"$(git log -1 --format=%s)\":"
git show --format= --stat HEAD

echo
echo "2. The hook runs git init in a temporary folder. The commit is in a linked worktree."
hook 'cd "$(mktemp -d)" && git init -q'
git worktree add -q ../linked
(
	cd ../linked
	echo four > c.txt
	git add c.txt
	git commit -q -m "four: add c.txt"
)
echo "   The commit is right, but in the main worktree git status says:"
git status || true
echo "   Because of: $(git config --show-origin core.bare) (git config core.bare false repairs it)"
