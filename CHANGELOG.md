# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.148.7] - 2026-12-31

### Fixed
- **`depquiet names` stopped with an error in a project with a shell script that calls one of its functions with an empty argument, `""`.**
- `depquiet names` took `{% else %}` and `{% endif %}`, in a template of a Dockerfile, for packages.
- **`depquiet names` said that anybody can take a name also when the only version that is asked for has a `+`, such as `1.2+ab12`.**
  PyPI takes no version like that, so nobody can publish it there. Now it says that. When the files name another index too, it is not
  reported.

## [0.148.6] - 2026-12-31

### Fixed
- **`depquiet names` stayed silent about a name that somebody took more than a year ago when the package has no code and asks for
  others.** It thought that the package was an alias. It still thinks so when the names have a word in common, or when it asks for a
  package that your project makes.
- `depquiet names` finds since when a file asks for a name also when the file was moved to another folder.
- `depquiet names` took the sentence "uvx can add options" for a command that runs a package called `can`.

## [0.148.5] - 2026-12-31

### Fixed
- `depquiet names` took a set of words in Python, `{"uv", "pip", "install", "acme"}`, for a command that installs `acme`.

## [0.148.4] - 2026-12-30

### Fixed
- **`depquiet names` does not say that somebody registered a `.no` domain after your files had it, when two organisations only merged.**
  The registry of Norway writes a new day when a domain goes from one organisation to another. `feide.no`, the login of the universities
  of Norway, is much older than the day that it has now, which is of 2022, the year of a merger. If your scripts download from a `.no`
  domain, 0.145.0 to 0.148.3 could say so, and it was false.

## [0.148.3] - 2026-12-30

### Fixed
- **`depquiet names` does not say that nobody has the domain of a university.** The registry of `.uk` answers "not found" about names
  such as `cam.ac.uk`, because it does not keep that list. The ones of `.tw` and `.ng` do it with some of theirs too. If your scripts
  download from one, 0.145.0 to 0.148.2 said that nobody had it, and it was false. Now DNS has to agree that there is no such domain.
  Where DNS does not work, the report says that it could not check it.
- A domain that is there, when only one of its hosts is gone, is not named as one that DNS does not know. A name under `.gov.uk` is not
  listed as not checked.

## [0.148.2] - 2026-12-30

### Fixed
- **`depquiet names` does not say that somebody registered a `.gov` domain after your files had it, when it was only renewed.** The
  registry of `.gov` writes "reregistration" each time that an agency renews a domain, and depquiet took it for a new owner. If your
  scripts download from one, 0.145.0 to 0.148.1 could say so, and it was false. It is the same with `.ml`, and could be with others that
  write it, such as `.ms` and `.ly`.
- The day when the registries of `.ai` (15 and 16 December 2017) and `.ml` (17 July 2023) changed their system is not taken for the day
  when a domain was registered. They gave it to all the domains that they had.

## [0.148.1] - 2026-12-30

### Fixed
- **`depquiet services` does not take `item.page.link` for a link of Firebase.** A property called `link` in your code was reported as
  a call to Firebase Dynamic Links, which closes on 11 January. Now it needs a real address, such as `acme.page.link` in quotes or
  after `https://`.
- The name of an API of Google or OpenAI in a list, such as `"customsearch.googleapis.com"` in a link that turns the API on, is not
  reported as a call to it.

## [0.148.0] - 2026-12-30

### Added
- **`depquiet names` looks at the domains of your Go modules.** The name of a Go module is an address: for `go.acme-old.dev/print`, Go
  asks `go.acme-old.dev` where the code is. When its authors do not renew the domain, nothing breaks, because the mirror of Go keeps the
  old releases. Then somebody else registers it, and can publish the next one, which `go get -u` and the bots that send updates take
  without a warning. depquiet reads every `go.mod` and says which modules have a domain that is free, that expired, or that was
  registered after the release that you use. Private modules (`GOPRIVATE`) are not told to anybody. See
  [docs/names.md](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/names.md#the-domains-of-go-modules).

### Fixed
- A domain that its owner only renewed is not reported as registered later. Some registries, such as the one of `.as`, write the
  day of a renewal as another registration.

## [0.147.1] - 2026-12-29

### Added
- **`depquiet services` knows two more: GitHub Models and Azure AD Graph.** GitHub retired GitHub Models on 30 July 2026,
  and its address still answers `200 OK` to everything. So GitHub's own action against spam, `github/ai-moderator`, which asks there,
  says "No spam or AI-generated content detected ✅" to any text, with a green check. If a workflow of yours uses it, depquiet says so.

### Changed
- A file where a call is sure does not come again in the list of the lines that it cannot tell.

## [0.147.0] - 2026-12-29

### Added
- **`depquiet services`: the online services that your code calls and that shut down.** Google closes three around the new year: the
  Perspective API, which many sites ask whether a comment is an insult, answers until 31 December, the Custom Search JSON API, with
  which many programs search the web, ends on 1 January, and Firebase Dynamic Links on 11 January. OpenAI closed Assistants in August,
  Videos in September, Evals and the prompts kept there in November, and fine-tuning on 15 December. No lockfile and no advisory says
  it. The command finds the calls in your files, in any language, and in the npm and Python packages you installed, and says since when
  they fail. It knows 16 services, each with the page of its maker, and `--list` shows them. See
  [docs/services.md](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/services.md).

## [0.146.1] - 2026-12-29

### Fixed
- **`depquiet models` finds the model of each provider.** A program with `{"openai": "gpt-4o", "anthropic": ...}`, used when nobody
  chooses a model, was not seen, and the report said "Your files name no model that goes away". OpenAI switches `gpt-4o` off on 14
  January 2027.
- **It does not say that your files name none when they do.** The lines that name a model that goes away, and that it cannot tell
  whether your code uses, are now listed with their place, also in `--json` (`named`). They do not change the exit code.
- In settings files (YAML, TOML, INI, `.env`) a name without quotes counts too.

## [0.146.0] - 2026-12-29

### Added
- **The release that `depquiet` tells you to take is checked.** It named the highest fixed release of a package's alerts, and that one
  can still have another of them. For PostgreSQL's Java driver 42.1.0 it could name 42.3.3, which still has the SQL injection
  CVE-2024-1597. Now it asks OSV.dev about the release first, and names the lowest one that no advisory covers, or says what stays. In
  GitHub's reviewed advisories this was wrong for 100 packages, among them `langchain-core`, `litellm`, `next` and gRPC for Go; now it
  is for 2, and there the report says it. See
  [docs/triage.md](https://github.com/samuelrojas-dev/depquiet/blob/main/docs/triage.md#the-release-it-tells-you-to-take).
- `--fix`, `--fix-plan`, the dashboard, the pull request summary, SARIF and `--json` (`upgrade_to`, `upgrade_leaves`) use it too.

### Changed
- The advisories of a scan with OSV.dev are downloaded eight at a time. A project with 34 alerts took 16 seconds, and takes 5.

### Fixed
- Reports of Trivy, Grype and Snyk that list a fixed release for each line (`2.2.28, 2.3.9`): the one above your release is shown.
  Before, it was the whole list or its first one.
- The commit in a range of an OSV record is not compared with your version number.

## [0.145.1] - 2026-12-29

### Fixed
- **The fixed release of the right registry.** Some advisories name the same word in two registries: `langsmith` is in PyPI and in
  npm. For a Python project with `langsmith` 0.5.0 locked, `depquiet` could say "update to 0.5.19", which is npm's; PyPI's is 0.7.31.
  It happened when the alerts came from OSV.dev, as in a `poetry.lock` without `pip-audit`.
- **Two packages with one name are two alerts.** With PyPI's `brotli` and the Ruby gem `brotli` in the same project, one of them
  could be left out of the report. Each one now has its line, with its registry and its own fixed release.
- A `requirements.txt` that writes `flask_cors` got its alerts without the fixed release, because the advisories write `flask-cors`.
- **"Your scanner does not report it" is checked against your scan.** Since 2026-12-29 GitHub's advisory about Brotli names
  `pyarrow` and the gem, after [a correction found with depquiet](https://github.com/github/advisory-database/pull/13197), and
  `brotli4j` has its own. `depquiet` kept saying that no advisory named them. They leave its list, and from now on a notice ends when
  the scan already has that alert.

### Changed
- In `--json`, an alert from OSV.dev says the registry of the package, in `ecosystem`.

## [0.145.0] - 2026-12-29

### Added
- **`depquiet names` finds the domains that nobody has.** `curl https://get.acme-old.dev | sh`, `pip install -f https://...`, a
  repository of Helm, Maven or Debian, a `<script>`, or the address where your program looks for its updates: when nobody renewed the
  domain, whoever registers it decides what everybody installs or runs. It asks the registry of each domain, and says which ones
  nobody has, and which ones expired and their owner can still get back.
- **The addresses that your program asks.** A typo in one of them (`url || "https://acmee-api.com"`) sends the key of your user to a
  domain that anybody can register.
- **Domains that somebody registered after your files had them**, among the ones that you take code from. Everything works, and only
  the date gives it away.

## [0.144.0] - 2026-12-29

### Added
- **`depquiet names --fix` writes the new addresses.** When the account of a repository is not on GitHub any more, or somebody made
  it again, GitHub often still sends the old address to the new one. `--fix` writes that new address in the files of your project,
  or with `--catalog plugins.json` in your list, in every place that has the old one, and changes nothing else. It says what is left
  for you: the ones that lead nowhere, the entries that are now twice in the list, and the pages of the old accounts.
- **A scope of npm that somebody made after you.** When a guide or a skill says `npx @acme/tool` and nobody had `@acme`, somebody
  can make that scope. `depquiet names` now reports it when everything in the scope is newer than your files, also when it is the
  name of a package that your own project makes and has not published.

### Fixed
- `https://www.github.com/acme/tool` is an address of GitHub too.

## [0.143.0] - 2026-12-29

### Added
- **`depquiet names` looks at what a function is called with.** Many install scripts have a function that downloads
  `https://github.com/$1/releases/...`, and call it with `acme-dev/tool`. It reads the calls of the same file, in shell, Python,
  JavaScript, TypeScript, Go, Rust, Java, C#, PHP, Kotlin and Swift, and says the line of the call.

### Fixed
- A sha256 in capital letters, as in the manifests of winget, is a sha256 too. And one that is near `curl ... | sh` is of another
  file: nothing compares what goes directly to a shell. Neither are the `AAAA...` and `0000...` that Nix writes where it does not
  know the hash yet.
- In a workflow with hundreds of projects in a list, and many steps that use it, some of the projects were not read.
- `raw.githubusercontent.com/wiki/acme/tool/...` is the wiki of `acme/tool`, and `["tap", "image/vnd.acme.tap"]` is not a tap of
  Homebrew.
- In a list of programs with an account and a repository apart, each account goes with its own repository, also when they are in
  lines that follow.

## [0.142.0] - 2026-12-29

Addresses that a program puts together, and the code of your packages.

### Added
- **`depquiet names` puts the variables of an address in their place.** Many programs write `REPO="acme-dev/tool"` in one line and
  `https://github.com/$REPO/releases/...` in another one. It knows how shell, Python, JavaScript, TypeScript, Go, Rust, Ruby, PHP,
  Java, Swift, PowerShell, Dockerfiles, Makefiles and workflows do it, and says the line that sets the variable, which is the one to
  correct. A constant can be in another file of the project ([Names](docs/names.md#in-the-code-of-a-program)).
- **`depquiet names --installed` reads the code of the packages that are installed**, in `node_modules` and in the virtual
  environment, and says which ones take something from an account of GitHub that is not there
  ([The code of your packages](docs/names.md#the-code-of-your-packages)).
- Where a program looks for its own updates: the `self_update` of Rust, the `selfupdate` of Go, `updateElectronApp`, `GithubSource`
  of Velopack, the Plugin Update Checker of WordPress, and the questions about releases with Octokit, `go-github` and PyGithub.

### Fixed
- A download with `curl`, `wget` or `ADD` is safe when its sha256 is near, such as `ADD --checksum=sha256:...`. The commit of an
  action is not the one of a download in the next line.

## [0.141.1] - 2026-12-29

### Changed
- For an address that is not there, the report also says to write the sha256 of the file. A commit is not enough advice for a
  program that downloads a file of a release.

### Fixed
- `owner: repoOwner` in a program is a variable, and not an account. In the settings of electron-builder, a name without quotes is
  only read in YAML.

## [0.141.0] - 2026-12-28

What a program takes from GitHub, in its own code.

### Added
- **`depquiet names` reads the commands that a program runs for its users**, such as `["plugin", "marketplace", "add",
  "acme-dev/tool"]`, with all the words in one line or one in each line. When a company changes its name, people correct the guides
  and forget these lines ([Names](docs/names.md#in-the-code-of-a-program)).
- Also what a program downloads from GitHub (releases, code, `raw.githubusercontent.com`, and which release is the last one), the
  templates that it copies with `degit` or `giget`, the plugins in the settings of a project, and where an application of
  electron-builder looks for its updates.
- It reads Go, Rust, Ruby, PHP, C#, Java, Kotlin, Swift, Dart and Lua files for this, and in guides also `degit`, `giget`,
  `cookiecutter`, `copier` and `gh repo clone`.
- The guide names more tools that see a part of this: snync, slopcheck, octoscan, github-actions-scanner and the study of Bloom
  Security.

### Fixed
- Placeholders of Microsoft's documents (`contoso`, `fabrikam`), `attacker/...` and `o/r` are not accounts to ask about.

## [0.140.0] - 2026-12-28

Pages of GitHub that nobody has.

### Added
- **`depquiet names` looks at what your files take from a page of GitHub**, such as `helm repo add acme
  https://acme-dev.github.io/charts`. When somebody changes the name of an account, GitHub sends the old address of a repository to
  the new one, but not the one of a page. It is gone until somebody registers the old name and puts something there. depquiet says
  when the account is not there, and when it is newer than the address in your files. It reads the charts of Helm, Argo CD, `curl`
  and `wget`, `kubectl apply`, the repositories of apt and yum, the indexes of pip, and `<script src>`
  ([Names](docs/names.md#pages)).
- It also reads more ways to take code from a repository: `go install ...@latest`, `cargo install --git`, `brew tap`,
  `gh extension install`, `asdf plugin add`, `kubectl apply` with a raw address, the modules of Terraform, CMake's
  `GIT_REPOSITORY` and the resources of Kustomize.

### Changed
- The end of the report says how many addresses of GitHub it asked about, and not how many repositories, because a page is not one.

### Fixed
- `github.com/apps/...` and `github.com/new/...` are not accounts, a link after the words "git clone" is not a clone, and
  `[a file](github:acme/tool/a.scala)` in a document of Paradox installs nothing. We saw these when we read the guides of more than 4,800 of
  the best known projects.

## [0.139.1] - 2026-12-28

### Fixed
- **When the API of GitHub did not answer one question about a long list, `depquiet names` did not ask the rest.** It went on with
  the pages of GitHub, which stop answering after some tens, so in one of our lists most of the repositories stayed without a
  check. The report said so. Now it asks again about half as many, goes on with the others, and waits when GitHub says that it was
  asked too much. Without a token nothing changes.
- npm takes no new name with a capital letter, so nobody can register `AcmeTool`. The report says that now.
- The tests in `.github`, such as `.github/scripts/test_docs.py`, are left out again. 0.139.0 read them. The actions in folders such
  as `.github/actions/test` are still read.
- The wiki of a repository (`git clone https://github.com/acme/tool.wiki.git`) is not a repository that is missing, and
  `github.com/c/...` is not an account.
- Two more sentences about a command are not taken for one ("pnpm install unexpectedly modified ...").

## [0.139.0] - 2026-12-28

Somebody has the name already.

### Added
- **`depquiet names` finds the accounts of GitHub that are newer than their address in your files.** When the owner of an account
  leaves its name and somebody takes it, the account is there and the address still works, so everything looks fine. depquiet
  compares the day when the account was made with the history of your project, and also sees when the repository was made again. It
  works in a project and in a list of plugins (`--catalog`)
  ([Names](docs/names.md#accounts-of-github-that-are-newer-than-your-files)).
- With a token in `GITHUB_TOKEN`, `GH_TOKEN` or `DEPQUIET_GITHUB_TOKEN`, the check of a project asks the API of GitHub too, as
  `--catalog` did. Without one it knows the month from the number of the account.
- `--catalog` reads a list in JSON whose file has no ending, such as `plugins`.
- `depquiet names` leaves out the actions that are in the
  [lock file of GitHub Actions](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles)
  (`.github/workflows/actions.lock`), because GitHub compares the number of the repository in every run.

### Fixed
- **An account that GitHub hides is not free.** Its page answers 404, and depquiet said that anybody could register the name. That was
  wrong, and it reached a report of ours. Now it asks for the picture of the account, which a hidden one still has.
- **`depquiet names` did not read the workflows and the programs called release, changelog, history, migrate or upgrade**, such as
  `.github/workflows/release.yml`, which has the keys to publish. It took them for documents about old versions. Now it only leaves
  out the documents. It also reads the actions of the project in folders such as `.github/actions/test` and `.github/actions/build`.
- In a project without Python or JavaScript, `depquiet names` always ended with the code 2. Now it is 0 when its install commands and
  its addresses of GitHub are fine.
- When the API of GitHub is busy, `depquiet names` asks it again two times before it goes on without it.
- **The date of a commit is not always right**, and depquiet took it as it was to say since when your files ask for a name. In some
  projects an old commit keeps its old date when it comes, years later. Now a date that contradicts the ones around it does not
  count.

## [0.138.0] - 2026-12-28

Long lists of plugins.

### Added
- **`depquiet names --catalog` asks the API of GitHub about 200 accounts at a time when there is a token** in `GITHUB_TOKEN`,
  `GH_TOKEN` or `DEPQUIET_GITHUB_TOKEN`. The token needs no permission, and is sent only to `api.github.com`
  ([Names](docs/names.md#your-list-of-plugins)).

### Changed
- `depquiet names` asks the server of GitHub's downloads first whether a repository is still where your files say, and looks only at
  the pages of the ones that are not. For most projects that is no page at all.

### Fixed
- **A long list without a token did not end.** GitHub stops showing pages to a connection after some tens of them, and 0.137 waited
  up to six minutes for each account that was left. Now it stops asking, and says which ones it could not check and what to do.
  Our guide said that thousands of accounts take some minutes: that was only true in a CI, where we had tried it.

## [0.137.2] - 2026-12-28

### Changed
- GitHub applied two more corrections to its advisories: Tinyauth's GHSA-3q28-qjrv-qr39 (high) and GHSA-xg2q-62g2-cvcm no longer
  flag the release that fixes them (github/advisory-database#13100 and #13101). depquiet stops reporting them, because the other
  scanners have the right range now. That makes 25 merged ([corrections](corrections/README.md)).

## [0.137.1] - 2026-12-28

### Fixed
- **`depquiet names` knows that npm refuses `acme-tool` when `@acme/tool` is there.** It said that anybody could take such a name.
  The maintainers of [commitlint](https://github.com/conventional-changelog/commitlint/pull/5260) tried to publish one and told us
  what npm answers. A name without its scope (`tool`) is another thing, and is still reported.
- The report of `--catalog` says "1 account", and not "1 accounts".

## [0.137.0] - 2026-12-27

Lists of plugins.

### Added
- **`depquiet names --catalog plugins.json` looks for GitHub accounts that are not there in a list of repositories.** Many programs
  install their plugins, themes or extensions from such a list. When an author changes the name of the account, whoever registers
  the old one and makes a repository called the same is in the list, with the trust that the program gives it. It reads a file or a
  folder in any format, and asks about each account once ([Names](docs/names.md#your-list-of-plugins)).

### Changed
- When GitHub says that it was asked too much, `depquiet names` waits as long as it says, up to 90 seconds each time.

## [0.136.0] - 2026-12-27

The plugins and the skills of coding agents.

### Added
- **`depquiet names` looks at the GitHub addresses of the plugins and skills that your files tell people to install**:
  `claude plugin marketplace add acme/tool`, `npx skills add acme/tool` and `gemini extensions install https://github.com/...`. A
  coding agent does what is written there, so it matters who has the account ([Names](docs/names.md#accounts-of-github-that-are-not-there)).

### Fixed
- `depquiet names` left out an address of `git clone`, or of a hook of pre-commit, when the next lines had the commit of another
  repository. It took that commit as the one of the first address, and said nothing. This was in 0.135.0.
- `git -c option clone https://...` is read as a `git clone`.

## [0.135.0] - 2026-12-27

Addresses of GitHub whose account nobody has.

### Added
- **`depquiet names` looks at the repositories of GitHub that your files take code from.** When an account changes its name, GitHub
  sends the old address to the new one, so `pip install git+https://github.com/acme-dev/tool` goes on working and nobody corrects
  it. But anybody can register the old name, make a repository called `tool` and get everybody who follows that line. The report
  has the addresses whose account is not there, with the new one when GitHub knows it. It reads `git+https` in requirements,
  documents and messages of your code, `git =` in TOML files, `git clone`, `curl`, `wget`, the actions of workflows, the hooks of
  pre-commit and `github:` for npm. An address with a whole commit is safe and is left out
  ([Names](docs/names.md#accounts-of-github-that-are-not-there)).
- At the end it names the repositories that GitHub sends to another account, and the ones that are not there although the account
  is. Those do not change the exit code.
- `--accept acme/tool` leaves out a repository. In JSON: `github_accounts_not_there`, `github_repositories_moved`,
  `github_repositories_not_there`, `github_not_checked` and `github_repositories_asked`.

### Changed
- `depquiet names` also asks `github.com`, without an account. When it does not answer, the addresses are listed as `NOT CHECKED`
  and the exit code is `2` if there is nothing worse, as with PyPI and npm.

## [0.134.0] - 2026-12-27

One account that has several of your names.

### Added
- **`depquiet names` says when one account has three or more of the names that you ask for.** Somebody can read the requirements of a
  project and take every name that is free on PyPI. In the report they were separate lines, and you had to compare the accounts to
  see it. Now it says how many there are, whose they are and when they were published (`same_account` in JSON)
  ([Names](docs/names.md#when-one-account-has-several)).

### Changed
- **A name with almost nothing inside is compared with your history however old it is.** The report says since when your files ask
  for the name and when somebody took it. Until now it only did that for the names taken in the last year, so an older one was only
  listed as almost empty. The names are the same ones as before, and so is the exit code.
- A name that is in quarantine on PyPI now says what that means: it may be malware.

## [0.133.0] - 2026-12-27

The message that says "You must install acme_auth".

### Added
- **`depquiet names` reads the messages that say to install something without a command.** When a module is not there, a lot of
  code says `"You must install acme_auth"`, and people write `pip install acme_auth`. If that package is only in the index of a
  company, or has another name than the module, nobody has it on PyPI, and whoever takes the name gets those people. Until now
  depquiet only read the messages with a command, such as `pip install acme-auth`. A message counts when the same file imports the
  module and goes on without it, and when it writes the name as the code does. If somebody took the name after your code had it,
  the report says that too ([Names](docs/names.md#where-it-looks)).

## [0.132.0] - 2026-12-27

Malware that the next install would bring.

### Added
- **`depquiet names` finds the ranges that get malware today.** A scanner that reads your lockfile sees a hijacked release once it is
  in there, and by then it has been installed. depquiet now also asks which version npm or pip would choose today for each range in
  your `package.json` files and your Python requirements. If that one is listed as malware, it says so, with a version to ask for
  instead, and the exit code is 1. When something contradicts the record it says what, and the exit code does not change.
  We compared the versions that it chooses with npm's own code on 12,512 ranges, and we tried it with the main `package.json` of 9,730
  public repositories: none of them got malware, and there was no false alarm
  ([Names](docs/names.md#malware-with-the-next-install)).

### Changed
- `depquiet names` now sends to OSV.dev the names that your project asks for and that PyPI or npm have. Before, it sent only the ones
  in its report. The names that your project takes from another registry are not sent.

### Fixed
- **The command that depquiet gives to write a missing `yarn.lock` no longer runs the scripts of the packages.** It said `yarn install`,
  which runs them before anybody has looked at the versions. Now it is `yarn install --mode=update-lockfile`, and
  `yarn install --ignore-scripts` for Yarn 1.

## [0.131.0] - 2026-12-27

Malware that npm forgot to remove.

### Fixed
- **depquiet called a real worm a possible false alarm, with exit code 0.** When npm still serves a release long after it was
  reported, and GitHub has no advisory that names it, depquiet takes the report for a possible false alarm and asks you to read it.
  Most of the time that is right. But npm can also forget one: we found working copies of a worm from March 2026 that npm still
  serves. Now a release that Google's open source security team named stays malware, whatever the registry did: it comes first in
  the report, no filter applies, and the exit code is 1. We looked at the releases that Google had named and npm still served, and
  all of them were real.

## [0.130.0] - 2026-12-27

Your new packages, before somebody else takes their names.

### Added
- **`depquiet names` lists the packages that your project makes and that are not on PyPI or npm yet.** Their code is public before the
  first release, and in the meantime anybody can take the name. A pending publisher of PyPI does not keep it, and npm wants the
  package to be there before it sets up trusted publishing. It says when a package of yours that people already install will ask
  for the new one in its next release.
- It only lists the ones that look like packages to publish, in a repository that has others on that registry, and not the examples,
  the fixtures or the ones that say that they are private. The exit code does not change. In the JSON, `not_published_yet`.

### Changed
- When a document says to install a package of your own that is not published yet, the report says that it is yours.

## [0.129.0] - 2026-12-27

Projects of Bun, and no more silence about what a scan left out.

### Added
- **depquiet scans projects of Bun.** It reads `bun.lock` (lockfileVersion 0 to 3) with its workspaces, catalogs, aliases, nested
  versions, private registries and packages from git, a URL or a file. What only development needs is filtered, as in npm. We
  compared it with `bun audit` of Bun 1.4.4 on the lockfiles of nine public projects: none of its 981 alerts was missing, and
  nothing that `bun audit --prod` reports was filtered. For `bun.lockb`, the binary lockfile of older versions, it says how to
  write the new one.
- In a Bun project, `--fix` and `--fix-plan` point to `bun audit fix --dry-run`, and `--license` reads the installed packages.

### Fixed
- **A `bun.lock` next to Python or another lockfile was left out without a word.** A project with a clean `requirements.txt` and a Bun
  frontend with 43 alerts got "No vulnerabilities found in 1 locked package", exit code 0.
- **So was a `package.json`, `Cargo.toml`, `composer.json`, `Gemfile` or `pubspec.yaml` that asks for packages and has no lockfile.** Now the
  report names it, with the command that writes the lockfile, and does not call the project clean (`"partial": true` in the JSON).
  The exit code does not change.
- With two lockfiles of JavaScript in the same folder, such as `package-lock.json` and `bun.lock`, only the one of npm or pnpm was
  read, in silence. Now the report says which one it left out.
- On Windows, with the project in another drive than the terminal, 0.128.0 stopped with an error when the lockfile was in a folder
  further up.
- `depquiet --fix-plan ./my-app` took the folder for the file where to write the diff.

## [0.128.0] - 2026-12-26

The first five minutes: we used depquiet as somebody who never saw it, and corrected what we met.

### Fixed
- **`depquiet models` said "No model that goes away" when it had not read the packages of the project.** `uvx depquiet models`, the
  command of the README, runs apart from your packages: in a project without a `.venv` it read the ones of depquiet itself, and
  the exit code was 0. Now it names the packages that it could not read, says how to read them, and the exit code is 2. The same
  for an environment that is out of date.
- A `package.json` without a lockfile was "no supported manifest". Now it says that the lockfile is missing and which command
  writes it, for npm, pnpm, Yarn, Bun, Cargo, Composer, Bundler, Pipenv and Dart. In a folder of a repository with many, it says
  where the lockfile is. A `package.json` that is not valid JSON says so.
- `depquiet names --scope ""`, a variable of a CI that is empty, looked at the project instead, and could end with 0. It is an
  error. `--scope @acme/tool` says that the scope is `@acme`.
- `depquiet names` offered to look at a scope that nobody has on npm, when a private package had it.

### Added
- `depquiet ./my-app` is the same as `depquiet --path ./my-app`. It was an error, below a list of every option.
- `depquiet name` answers "Did you mean depquiet names?" in one line.
- `depquiet names --scope` says how many packages it is asking about, when somebody is looking: the large ones take half a minute.
- The README begins with what you want to know and the command for it. A test runs every command of the documentation through
  the program, to see that it is understood.

## [0.127.0] - 2026-12-26

Who has the names of your packages without the scope.

### Added
- **`depquiet names --scope @acme` looks at every package that a company has on npm.** `@acme/tool` can only be published by acme, and
  `tool` by anybody: it is what a person or a coding agent installs when they forget the scope. It finds the names that somebody
  else took after the package was there, and the ones that were malware, with their days, who has them, and whether they run
  something when they are installed. The programs of the packages (`npx acme-run`) count too. It needs no repository
  ([The names of your packages without the scope](docs/names.md#the-names-of-your-packages-without-the-scope)).
- It says how many of the names nobody has, and does not list them, because the log of a CI can be public. `--json` has them.
- In a project that has packages of a scope, `depquiet names` says how to look at them.
- An example such as `npm install acme-config-example` is reported when somebody took the name after your files, or when it was
  malware. When nobody has it, it still is not.

## [0.126.0] - 2026-12-26

Names that were malware, and names of npm that somebody took after you.

### Added
- **`depquiet names` finds the names that npm took away because they were malware, while your files still ask for them.** npm keeps
  such a name with an empty package, so the command in your guide works and nobody looks at it. The report has the record of the
  malware, from when to when somebody else had the name, and since when your files have it: whoever did what they say in those days
  got what was there ([Names that were malware](docs/names.md#names-that-were-malware)).
- **It finds the names of npm that somebody took after you**, as it did with PyPI: in your `package.json` files, in `npm install`, `npx`
  and `npm create`, and in the MCP servers of your configurations.
- It asks OSV.dev whether the names of the report have a record of malware, and says so: also for a name that nobody has today.
- `--json` has `removed_as_malware`, `kept_by_npm`, `malware_not_checked`, and `malware_records` for each name. In
  `taken_by_somebody`, a name of npm has `on_npm_since`.

### Changed
- The exit code is 2 when OSV.dev does not answer about a name that npm keeps, and there is nothing else to report.

### Fixed
- A guide that says `uvx acme-tool`, with nothing between the two, was not found in the history, so a name that somebody took after
  it was not reported.
- `npx --no-install acme`, `npx --no acme` and `npx --offline acme` never ask npm, and are not reported any more. Neither are the
  values in `--unsafe-perm true`, `--cpu x64`, `--linker hoisted` and `bunx --env-file ci.env`, nor the folder in `bun init acme`.
- `pnpm create @acme/create-app` is `@acme/create-app`, and not `@acme/create-create-app`.

## [0.125.0] - 2026-12-26

Names that somebody took after you.

### Added
- **`depquiet names` finds the names that your files had before PyPI did.** A guide says `pip install acme-tool` for a package that
  was never published. The day that somebody takes the name, the command works again, with their code, and a tool that asks
  whether the package exists sees no problem. For every name that is new on PyPI (the last year), it asks git since when your
  files have it. If they had it first, and nothing says that the package is yours, it tells you since when, who has it now and
  where its page says that it comes from ([Names that somebody took after you](docs/names.md#names-that-somebody-took-after-you)).
- `--json` has them in `taken_by_somebody`, with `history_is_cut` for a clone without its whole history. In GitHub Actions, give
  `actions/checkout` `fetch-depth: 0`.

### Changed
- `--accept` is for these too: a package that is fine, because you know whose it is.
- The exit code is 2 when git does not answer about a name, and there is nothing else to report.

## [0.124.0] - 2026-12-26

What npm asks for by itself, and what coding agents run.

### Added
- **`depquiet names` looks at the optional parts of your npm packages.** Many packages bring one for each kind of computer, such
  as `acme-linux-x64`. When npm does not have it, it installs the rest and says nothing, and whoever takes the name is in the next
  install. It checks what the packages of your `package.json` files ask for in their newest release, and every package of a
  `package-lock.json` ([Where it looks](docs/names.md#where-it-looks)).
- **It says how to write the command.** `npx acme-run` asks npm for `acme-run`, also when it is a program of `acme-tools`. If one of
  your packages has that program, the report names it and gives the command that asks for the right one: `npx --package=acme-tools
  acme-run`, or `uvx --from acme-tools acme-run`.
- It reads more files: `Dockerfile.ci` and other images with an ending of their own, and the rules of Cursor (`.mdc`).
- An index that is in a variable (`pip install $ACME_INDEX_URL acme`) counts as another index: the report says that it cannot see
  which one it is, and what happens if PyPI is asked too.

### Fixed
- `depquiet names` left out commands such as `uv --no-config pip install`.
- It read only the first 400 characters of a command. A long one in a Dockerfile was cut, and half of a name counted as a name.
- It no longer reports commands that a text says not to run ("Do not suggest `pip install acme`", "`pip install acme` does not
  work"), or a list for apt or conda that has the name of a requirements file.

## [0.123.0] - 2026-12-25

npm, `npx` and MCP servers.

### Added
- **`depquiet names` knows npm.** `npx acme-tool` runs whatever npm has under that name, right away. It now finds the names that
  nobody has, and the ones that were removed and that others can take:
  - in the commands of your documents, messages, workflows and Dockerfiles: `npm install`, `npx`, `npm create`, `yarn`, `pnpm`
    and `bun`;
  - in your `package.json` files. In `optionalDependencies` npm goes on without a package that is not there, and does not say
    so.
- **The MCP servers of a configuration.** What `"command": "npx"` or `"command": "uvx"` starts, in files such as `.mcp.json`, and
  in the documents that people copy it from ([Where it looks](docs/names.md#where-it-looks)).
- A name with a scope that somebody has, such as `@acme/tool`, is only mentioned: nobody else can publish it. A scope that nobody
  has is reported.
- It says when PyPI or npm would refuse a name because it is too similar to a package that exists: another hyphen, and on PyPI
  `l` or `1` instead of `i` too.

## [0.122.0] - 2026-12-25

Names that somebody else took already.

### Added
- **`depquiet names` finds almost empty packages of somebody else.** When a name that nobody had is taken, everything installs
  again, and a tool that only looks for missing names goes silent. It now says when a package that your project gets has almost
  nothing inside and belongs to other PyPI accounts than whoever asks for it: how much code it has, since when, whose it is, and
  how your project gets to it ([Almost empty packages](docs/names.md#almost-empty-packages)). It reads the files without
  installing or running them. `--accept NAME` is for the ones that are fine.

### Fixed
- `depquiet names` reads more install commands as pip does: quoted words (`"acme >= 1.2"`, `--exclude-newer "3 days"`), commands
  inside of a quoted text, and lists in Python with calls or variables in the middle. It no longer takes a word of the sentence
  around a command, a piece of a path (`venv / "bin" / "python"`) or `mylib` for a package.
- `depquiet ... | head` said that there was a bug in depquiet when `head` had read enough. It ends quietly now.

## [0.121.0] - 2026-12-25

Names that nobody has.

### Added
- **`depquiet names`**: does your project ask PyPI for a name that nobody has there? Whoever registers it decides what you
  install next ([Names](docs/names.md)). It looks in three places:
  - your dependencies: when the newest release asks for such a name, in the extras that you use too, pip and uv give you an
    older one without saying why. It says which one, how old it is, and since when;
  - your requirements and lockfiles: also when a package comes from your own index and PyPI is asked as well
    (`--extra-index-url`), and when your own package on PyPI asks for one that only your repository has (`tool.uv.sources`);
  - the install commands in your documents, notebooks, messages, Dockerfiles and workflows.

  It installs nothing and runs nothing. What PyPI did not answer about is listed as not checked, with exit code 2.

## [0.120.1] - 2026-12-25

A page where anybody can see it, and older versions.

### Added
- **[Check the date on your packages](https://samuelrojas-dev.github.io/depquiet/)**: a page where you paste your
  `requirements.txt`, a lock file, the output of `pip freeze` or your code, and see which of your packages ask for an AI
  model that is switched off, or soon will be. It knows what each version since January 2024 asks for, and since which
  one it does not any more. It also has the last day of 222 models, as a calendar too. The *site* workflow looks for new
  versions every day, so a package that is fixed leaves the page.
- [Which AI model do you get when you do not choose one?](research/2026-12-default-models/README.md#older-versions) has
  the older versions of the 738 packages that work with AI models. On the day that a model is switched off, two of every
  three packages that had it as a default (157 of 232 since September 2024) still have it in their newest version.
- [When the model behind an AI guard is switched off, does it still guard?](research/2026-12-ai-guards/README.md) I gave
  20 guards something to stop, the day before their model goes and the day it is gone. 14 still stop it and 6 let it
  through, among them OpenAI's for Python, and one each of Google, Anthropic and Cisco.
- `corrections/pr_audit.py`: checks that every open correction's pull request still says what its
  record says. GitHub's form can leave an old range next to the new one; it found that in one
  pull request and an outdated fixed release in another. The weekly *correction impact* workflow
  runs it.

### Changed
- `depquiet models` is five times faster with a package such as agno: 3 seconds instead of 15 in a small project. It
  opened every file with the word "id", because a class of agno has a field with that name.
- Six more corrections are recorded as confirmed by a maintainer of the package: the five Handlebars
  ones and joi's GHSA-6w3j-5fw6-r9vr. That makes 16.

### Added
- `corrections/twin_names.py`: finds releases an advisory covers under one package name and
  leaves out under another (joi 17.1.1 is both `@hapi/joi` and `joi`), comparing the two
  published artifacts file by file. The weekly *fixed in release* workflow runs it.

### Added
- `corrections/major_gap.py`: ranks npm advisories whose range starts at a new major with
  nothing below it, by the last week's downloads of the previous major. The *correction
  impact* workflow runs it, to choose which ranges to check by hand next.

### Changed
- The late-ranges study counts how much the left-out releases are used: about 37.5 million npm
  downloads a week (node-tar, glob-parent, Handlebars) and 12.8 million crates.io downloads in
  90 days (gix, yamux, Apollo Router, soroban), from `corrections/impact.py`.

### Added
- `corrections/impact.py` and a weekly *correction impact* workflow: for each open correction,
  the releases it adds and their downloads (npm last week, crates.io last 90 days, RubyGems
  and NuGet all time). On December 19, 2026 the releases added by the gix and yamux
  corrections had 10.7 million and 2.2 million crates.io downloads in 90 days.

### Changed
- Four corrections record their copy in the Go vulnerability database, which `govulncheck`
  reads, and the suggested edit sent there (golang/vulndb#7157 to #7160). The late-ranges study
  now counts 23 corrections, with NukeViet and the tag-based check.

## [0.120.0] - 2026-12-25

What will your program do on the day that its AI model is switched off?

### Added
- **`depquiet rehearse --day 2027-01-14 -- python my_app.py`** runs any program as if it were another day. The models of
  OpenAI, Anthropic and Google that are off by then answer "not found", as their APIs do, and the other calls go on to
  the real API, with your key. At the end it says which models the program asked for
  ([how](docs/models.md#what-will-my-program-do-that-day)).

## [0.119.0] - 2026-12-25

Which AI models does your project ask for, and until when do they work?

### Added
- **`depquiet models`**. Providers switch models off on a date: OpenAI's next one is 14 January 2027, for `gpt-4o`,
  `gpt-4o-mini`, `gpt-4.1` and `gpt-4.1-mini`. The command says where your files ask for one that is off or goes soon,
  and it reads the Python packages you installed too, because they choose a model when you do not: `ChatOpenAI()` of
  langchain-openai 1.8.11 asks for `gpt-3.5-turbo`, off since 23 October. It runs nothing and sends nothing
  ([AI models](docs/models.md)).
- The days of 222 models of OpenAI, Anthropic and Google, and a weekly check that they are still the ones that the
  makers publish (`corrections/ai_models.py`).
- [Which AI model do you get when you do not choose one?](research/2026-12-default-models/README.md) I ran 28 programs
  that choose none, with the newest versions: 16 packages ask for a model that is off already, and 6 more for one that
  goes in January or February.

## [0.118.1] - 2026-12-24

A git hook that runs depquiet does not change the commit any more.

### Fixed
- With `git commit -a`, and in a linked worktree, git lends its hooks the index of the commit that it is making.
  depquiet passed it on to the programs that it starts, and a package from git that pip-audit or npm cloned there wrote
  its own files in that index. The commit failed with "invalid object". If the package was an older release of the
  same project, it ended well and had the files of that release. Now the command line and the MCP server start
  everything without the variables of the hook. `git reset HEAD~1` undoes a wrong commit, and the files in the
  folder are right.

### Added
- [A study of the same bug in 26 tools](research/2026-12-git-hooks/README.md): 14 have it, at their newest versions,
  and one line of git is enough to see it.
- [How to run depquiet in a git hook](docs/ci.md#in-a-git-hook).

## [0.118.0] - 2026-12-24

depquiet reads the code of the forks that you build, and says whether they have the fix.

### Added
- The code of a package with no release to compare (a fork or a folder in `go.mod`, a branch in `composer.lock`,
  a commit in `requirements.txt` or `Pipfile.lock`) is compared with the fix of each advisory. If it lacks the
  fix, it is an alert like any other. If it does not have the bug, the package is listed under CHECKED IN THE
  CODE. What the code does not settle is still listed as not checked. [How it
  works](docs/not-checked.md#the-code-is-compared-with-the-fix), and [how often it is
  right](benchmarks/fork_check/README.md).
- The same for a package from git that has a version number. A fork can have the fix and keep the old number:
  its alert is filtered then, with the reason `fixed_in_code`.
- The evidence is in every report: the commit, the files, and the release that they are the same as, or how many
  lines were found. `depquiet explain` shows it for one alert. In `--json`, an alert has `fix_reading` and
  `by_code`, and `checked_in_code` lists the packages that do not have some bugs. The MCP server's answer has
  `fix_reading` and `checked_in_code`.
- When GitHub does not answer, the report says so, and what could not be read stays not checked.

### Changed
- The alert of a fork went to REVIEW. Now its code decides, and it goes to REVIEW when that settles nothing.
- An alert that is in CISA's list of exploited vulnerabilities goes to REVIEW, and not to ACTION, when the code
  has the fix: there is nothing to update.
- When a package comes from GitHub and an advisory names it, a scan asks GitHub for the files of the fix, and
  uses `git fetch` in a temporary folder ([what is sent](SECURITY.md#what-depquiet-sends-over-the-network)).
  `--offline` turns it off.

### Fixed
- In a git hook of a linked worktree (`git worktree`), `--range-check` and `--fix-evidence` marked the project's
  main repository as bare, and git said there "this operation must be run in a work tree". Git gives the hook the
  name of the repository in `GIT_DIR`, and depquiet's temporary ones used it. `git config core.bare false` repairs
  one.
- A lockfile with nothing but packages from git ended in an error when pip-audit was not installed.
- An alert from `pnpm audit` did not say that the package comes from git.

## [0.117.0] - 2026-12-24

Your next scan can show alerts that were always there: see *Security*.

### Security
- depquiet left out, without a word, packages that a lockfile takes from git, a URL, a file or a folder. A
  project with rack 2.2.3 from GitHub, which has 39 known vulnerabilities, got "No vulnerabilities found" and
  exit code 0. It happened with `poetry.lock`, `uv.lock` and `Pipfile.lock` in every release up to 0.116.1,
  with `Gemfile.lock` since 0.75.0, with compiled requirement files since 0.34.0 and with `yarn.lock` in 0.116.0
  and 0.116.1 ([the whole list](docs/not-checked.md#before-01170)). They are compared now by the version number
  that the lockfile gives, and the alert says where the package comes from.

### Added
- Every scan ends with three counts: how many locked packages have alerts, how many have none, and how many
  could not be checked. A clean scan says how many packages it looked at. The idea is Alex Shev's.
- [What could not be checked](docs/not-checked.md) is listed: a fork or a folder in `go.mod`, a branch in
  `composer.lock`, a commit in `requirements.txt` or `Pipfile.lock`. They have no release to compare, so
  depquiet names the advisories whose fix they may lack. The exit code does not change, and the project is
  not called clean. For a fork in `go.mod`, `govulncheck` and `osv-scanner` say nothing.
- `packages` and `not_checked` in `--json` and in the MCP server's answer, `locked_from` and `from_fork` in an
  alert, both sections in the job summary and the HTML report, and a `not-checked` output in the GitHub Action.
- `depquiet advisory` says how many published versions are affected, how many are not, and how many are unknown.
- [A study of 1,704 popular projects](research/2026-12-not-checked/README.md): 434 lock a package from outside a
  registry, and in 16 it may lack the fix of a known vulnerability.

### Changed
- The alert of a package from a fork goes to REVIEW: a fork can have the fix and keep the old version number.
  A fork is a repository that is not the one npm, PyPI, RubyGems or crates.io names for the package.
- `partial` in `--json` is also true when something could not be checked.

## [0.116.1] - 2026-12-24

### Fixed
- The README of 0.116.0 said that `pip-audit` answers "No known vulnerabilities found" when you pin a release
  that PyPI removed as malware. That is its answer where the release is installed, for a `pylock.toml` and
  for a requirements file with `--disable-pip`. With a plain `-r requirements.txt`, pip does not find the
  release and pip-audit stops with an error. The code is the same as in 0.116.0.

## [0.116.0] - 2026-12-24

Malware is not one more alert, and depquiet treated it as one. Your next scan can fail on a release that
was always there: see *Security*.

### Security
- depquiet hid malware, in every release from 0.3.0 to 0.115.0:
  - It filtered a hijacked release like any other alert. A project with `eslint-config-prettier` 10.1.7 as
    a development dependency got "FILTERED: 2 alerts (100%)" and exit code 0, though `npm audit` reports it
    as critical. That release runs when it is installed, whoever imports it.
  - With pip-audit installed, a project that pins `litellm` 1.82.7, or another release that PyPI removed,
    got "No vulnerabilities found". pip-audit skips what PyPI does not have, and depquiet did not say so.

  Now malware comes first in every report and no filter, policy, baseline or package-wide ignore entry
  hides it. If a scan told you that everything was fine, run `depquiet history`: it says whether any of
  your past lockfiles had one of these releases.

### Added
- [`depquiet history`](docs/malware.md#was-it-ever-there-depquiet-history): did this project ever depend on
  a release that is malware? It reads every version of every lockfile, requirement file and
  `package.json` in the git history, on every branch, and says from when to when each malicious release
  was there. A hijacked release is on the registry for hours, so by the time its advisory is out today's
  lockfile is usually clean.
- Every scan of npm or Python dependencies asks OSV.dev for known malware among all the locked releases,
  also the ones in development requirement files. `npm audit` has no malware advisory for `posthog-js`
  1.297.3 or `@nx/devkit` 21.5.0.
- A malware report that something else contradicts goes to REVIEW with the reason, never filtered. npm
  still serves 2,249 releases that the OpenSSF's database names as malware, and GitHub's advisory for
  `@ensdomains/ens-contracts` is for every release, though only 1.6.1 was hijacked.
- `malware` and `malware_doubt` in `--json` and in the MCP server's alerts, and a `malware` output in the
  GitHub Action.
- A [page about malware](docs/malware.md) and the [study behind it](research/2026-12-malware/README.md).

### Changed
- OSV.dev now receives the names and versions of all the npm and Python packages you lock, private ones
  included; before, it did only when depquiet read the lockfile itself. `--offline` turns it off.

### Fixed
- The releases that pip-audit skips because PyPI does not have them are named in the report and looked up
  on OSV.dev. `torch` 2.3.1+cpu, from PyTorch's own index, has 20 alerts that did not show.
- The copies nested in an npm 6 `package-lock.json` are read. Yarn's aliases (`x@npm:real@1.0.0`) are
  looked up by the package's real name, and a project's own workspaces, links and git dependencies are
  not looked up as npm packages.

## [0.115.0] - 2026-12-23

Your next scan can show alerts that were always there and depquiet did not tell you about: see *Fixed*.

### Security
- `depquiet --fix` could install a package from a stranger
  ([GHSA-c7g7-7g63-3xvg](https://github.com/samuelrojas-dev/depquiet/security/advisories/GHSA-c7g7-7g63-3xvg)).
  For an alert that is not npm's, like one on a Ruby gem or a Rust crate, it ran npm with the same name.
  `npm install rack@2.2.26` asks for whatever somebody published on npm as `rack`; if npm has that name
  with that version, it goes into your project, and npm 11 and older also run its install scripts (npm
  12 does not, unless you allow them). A scan without `--fix` never installs anything. Now npm runs only
  for a package the project already gets from npm, and the other changes are listed for you to make.
  Nobody has reported a case.

  It happened with:
  - another scanner's report (`--stdin --fix`), from 0.17.0 to 0.114.0
  - the lockfiles of Ruby, Rust, .NET and Dart projects with no npm or Python dependencies, from 0.31.0
    to 0.114.0
  - Python projects, when pip-audit was not installed, from 0.31.0 to 0.114.0

  If you ran `--fix` on one of those, look in `package.json` and `node_modules` for packages you do not
  know. If the project has no `package.json`, look also in the folders above it: npm uses the nearest one
  that has it.

  Corrected on December 24, after running every release: the first version of this note left out Python
  projects, and said that npm always runs install scripts.

### Fixed
- Next to npm or Python dependencies, a `composer.lock`, `Gemfile.lock`, `go.sum`, `Cargo.lock`,
  `pubspec.lock`, `packages.lock.json` or `gradle.lockfile` was not scanned, and nothing said so: a
  project with 39 alerts in its `Gemfile.lock` and a clean `package-lock.json` got "No vulnerabilities
  found". So was a `yarn.lock` next to Python. This was so since 0.17.0. All of them are scanned in one
  run now, through OSV.dev. With `--offline` or `--scanner npm`, the report names what it leaves out.
- In a project with npm and Python, and without pip-audit, the Python part read every lockfile: npm's
  alerts came twice, or Python was said to be scanned when it has no lockfile. Each part reads its own.
- A report that leaves something out does not call the project clean, in the terminal, in the pull
  request summary or in the HTML report. The JSON has `partial`.
- `2.4.7-p8` is Composer's name for a patch that comes after 2.4.7. It was called a pre-release, and
  passed over when choosing the release to move to.
- In a pnpm or Yarn project, `--fix` ran npm, which writes a `package-lock.json` of its own. It lists the
  changes now.
- When some of a package's alerts list no fixed release, "update to" says how many.
- In SARIF and in annotations, an alert from OSV.dev points to its own lockfile, not to `package.json`.
- A fix plan takes only the alerts of the lockfile it changes. A crate can have the name of a Python
  package.

### Added
- PHP applications are checked by the name their advisories use. A shop on Magento 2.4.7 locks
  `magento/product-community-edition`, and its advisories name `magento/community-edition`: OSV.dev
  has 0 alerts for the first and 100 for the second, among them CVE-2024-34102 and CVE-2025-54236, used
  in mass attacks. It is the same for Adobe Commerce, Mautic, Concrete CMS, October CMS and Winter CMS.
  Others, like Moodle, are never in their own lockfile: depquiet reads the version that 21 of them write
  in one of their files, or the release tag of a clone for the rest. One in four of GitHub's advisories
  for PHP (1,652 of 6,580, 211 of them critical) names only applications not found installed in any
  public lockfile read. [The study and its limits](docs/applications.md).
- `corrections/applications.py` and a weekly workflow check that each of those files still gives the
  version of the application's newest releases.

## [0.114.0] - 2026-12-23

### Added
- Every scan reports three bugs in `libcontainer` that can let a container reach the host:
  CVE-2025-54867 (before 0.5.5), CVE-2025-62161 and CVE-2025-62596 (before 0.5.7). It is the Rust
  library the youki runtime is built on, and other projects use it on its own, but GitHub's
  advisories name only `youki`, so OSV.dev does not report them. Snyk already does. The code was
  checked in its 22 releases. The corrections were sent to GitHub
  ([#13224](https://github.com/github/advisory-database/pull/13224),
  [#13231](https://github.com/github/advisory-database/pull/13231) and
  [#13232](https://github.com/github/advisory-database/pull/13232)). The last two also name
  `libcgroups`, by mistake: it does not have these bugs, and depquiet does not report it.

### Changed
- The text above these corrections says that scanners *that use them* report the release clean.
  Others, like Snyk, keep their own ranges.

### Fixed
- The 0.113.0 notes said that each release of `lfx` and `langflow-base` had been read. Only two of
  each had. All the final ones have been checked now: `lfx` has the code with no check from 0.1.0 to
  1.10.0, and `langflow-base` from 0.0.22 to 0.6.9 in its own copy and from 0.7.0 to 0.10.0 through
  `lfx`. Its first nine releases, from April 2024, only name the tool in a configuration file.
- The notes about the scripts in `corrections/` are back under *Unreleased*. The 0.113.0 release had
  taken them as its own.

## [0.113.0] - 2026-12-23

### Added
- Every scan reports two more packages that carry the Langflow Python REPL remote code execution
  (CVE-2026-10561, critical): `lfx` and `langflow-base` on PyPI. GitHub's advisory
  GHSA-8qpj-27x8-pwpq names only `langflow`, but the Python Interpreter and Python REPL components
  and the fix live in `lfx`, the Langflow executor: `lfx` 1.10.0 runs the user's Python with no
  gate and 1.10.1 adds one, and `langflow-base` 0.10.0 depends on the unpatched `lfx` and is fixed
  in 0.10.1. The two sibling Langflow advisories already name `lfx` and `langflow-base`, so a
  direct install of either is unflagged for this one. The correction was sent to GitHub
  ([#13211](https://github.com/github/advisory-database/pull/13211)).

## [0.112.0] - 2026-12-23

### Added
- Every scan reports the bugs used in real attacks that are in the browser Playwright, Patchright or
  Puppeteer installs. `playwright` 1.43.0 opens pages with a Chromium from April 2024 that has 6 of
  them, without its sandbox, and no advisory for `playwright` says so. It is not reported when only
  the project's tests use it ([docs](docs/browsers.md)). `depquiet org` does the same.

## [0.111.0] - 2026-12-23

### Added
- Every scan reports six more packages that carry the Brotli decoder with CVE-2026-111497
  (Node2Shell), which is used in real attacks: `pyarrow`, `pymupdf`, `curl-cffi` and `pycurl` on
  PyPI, the `brotli` gem, and Maven's `brotli4j`. GitHub's advisory names only PyPI's `brotli` and
  `brotlicffi`, and updating those does not change these copies. All six have a fixed release. Each
  release was read to see which code it has ([docs](docs/unnamed-packages.md)).

### Fixed
- `corrections/unnamed_packages.py` stopped reading a release line at the first release without the
  vulnerable file, or at the first one with the code when an older one did not have it. No package
  listed before was missing a release because of it.

## [0.110.1] - 2026-12-23

### Changed
- GitHub applied four more corrections, 23 in all: joi's GHSA-6w3j-5fw6-r9vr and Black's
  GHSA-3936-cmfr-pm3m, both approved by a maintainer of the package first, Grafana's
  GHSA-q53q-gxq9-mgrj and MinIO's GHSA-2pxw-r47w-4p8c. Scanners alert on them now, so depquiet no
  longer repeats them.
- Six more Go advisories that name a package instead of its module are reported, all in golang.org/x:
  three in `image`, and one each in `net`, `text` and `sys`.
- The docs say how the Node.js bug was checked in the published executables, and what is known about
  Dependabot.

## [0.110.0] - 2026-12-23

### Fixed
- **`--from-sbom` reported Java projects clean.** depquiet asked OSV.dev about `group/artifact`,
  advisories say `group:artifact`, and OSV.dev answers an unknown name with no vulnerabilities. A
  CycloneDX file with `log4j-core` 2.14.1, the Log4Shell release, came back as "No vulnerabilities
  found". It happened with every CycloneDX or SPDX file with Maven packages and no vulnerabilities
  of its own, in every version since 0.60.0. If you checked one, please check it again.
- One component of a type OSV.dev does not cover (a Debian package, a GitHub Action) made the whole
  SBOM scan fail. The others are now checked, and the report says how many were not and why. A
  component without a version is counted there too, instead of getting every advisory of its
  package, and the same name in two registries is two packages.
- Alerts for an app's own Electron were filtered as development-only, because Electron's guide
  installs it in `devDependencies`. The packager ships it, so they are shown, unless only the
  project's tests use it.
- SBOM and OpenVEX output writes Maven packages as `pkg:maven/group/artifact`.
- The weekly checks of the module path and bundled program lists could not fail: a pipe hid their
  result.

### Added
- Every scan reports the vulnerabilities of the Node.js inside a package you lock. `npm install
  node@22.10.0` installs a Node.js with 72 known ones, CVE-2026-111497 ("Node2Shell", used in real
  attacks) among them, and `npm audit` finds none. It covers npm's `node` and the packages it
  installs, PyPI's `nodejs-wheel-binaries`, `nodejs-wheel`, `nodejs-bin` and `comfy-agent-node`, and,
  for the exploited bug their code reaches, `playwright`, `patchright` and `rebrowser-playwright`.
  The Node.js and Deno that pnpm downloads itself (`node@runtime:`) are checked too
  ([docs](docs/node-runtime.md)).
- Every scan reports the Chromium bugs used in real attacks that the Electron you lock still has: 62
  of the 75 on CISA's list reached Electron 8 or later, and GitHub's advisories name `electron` for
  3 ([docs](docs/electron.md)).
- Every scan reports 17 packages that hold the code of an exploited vulnerability while its advisory
  names another package: `spring-cloud-gateway-server`, `activemq-all`, `spark-core`,
  `tomcat-coyote`, `rolldown-vite`, `marimo-base` and others ([docs](docs/unnamed-packages.md)).
- These lists, and the advisory corrections, are also checked against the components of an SBOM,
  given with `--from-sbom` or piped in.
- A weekly workflow rebuilds the three lists.

### Changed
- `depquiet org` and the GitHub Actions summary group the vulnerabilities of a program inside a
  package instead of listing every one.

## [0.109.0] - 2026-12-23

### Added
- Every scan reports vulnerable programs inside a package you lock. npm's `deno` installs the Deno
  runtime, but Deno's advisories name only the Rust crate, so `npm audit` finds nothing in 2.5.0,
  a release with 16 known vulnerabilities. The list covers 60 advisories (8 critical) and
  17 npm and PyPI packages, among them `@microsoft/kiota`, `mise` and `devspace`; each of the
  956 releases was checked to install that version of the program
  ([docs](docs/bundled-programs.md)). A weekly workflow rebuilds it.
- 23 more records about another product are filtered, 37 in all. PyPI's database blames the Python
  clients of Apache Atlas, DolphinScheduler, SkyWalking and BookKeeper for bugs in their Java
  servers, `late` for a bug in Weblate, and `tryton`, `torch-npu`, `tink`, `authentik-client` and
  others for bugs in a sibling project ([docs](docs/wrong-packages.md)).

### Fixed
- A scan whose scanner reports nothing no longer says "No vulnerabilities found", nor the GitHub
  Actions summary "All clear", when the same lockfiles hold releases with vulnerabilities the
  scanner misses. The summary now lists them.

### Changed
- The docs say what became of the 100 entries where PyPI's database and GitHub's advisories name
  different packages: 37 are PyPI's mistake, 16 cover no release, and 47 are left alone.

## [0.108.3] - 2026-12-23

### Added
- `browser-use` from 0.6.0rc1 and before 1.0.0 is reported (CVE-2026-136453, high): its allowed
  domains can be bypassed. GitHub's advisory names npm instead of PyPI, so pip-audit, OSV.dev and
  Dependabot do not alert on the Python package. Sent as github/advisory-database#13145.

## [0.108.2] - 2026-12-22

### Added
- Five advisories that name the right package in the wrong registry are reported. GitHub's advisory
  says PyPI for a bug in npm's `mcp-remote` (critical), and npm for bugs in the Python servers of
  Open WebUI (three) and MLflow. The people who use those packages get no alert from them. The
  corrections were sent to GitHub by others; each was checked here in the published packages.
- `corrections/registry_names.py` finds more of them: advisories whose versions this registry does
  not have and another one does. The weekly *registry names* workflow runs it.

### Changed
- The Black correction (GHSA-3936-cmfr-pm3m) is recorded as confirmed: a maintainer of Black approved
  github/advisory-database#13136. That makes 17.

## [0.108.1] - 2026-12-22

### Added
- Three PyPI packages that ship a vulnerable Java program are reported. The advisories name only
  the Maven packages, so Dependabot does not alert on them, and pip-audit and OSV.dev report
  pyspark 4.0.0 and apache-flink-libraries 2.2.0 clean:
  - `pyspark` before 3.5.7 and 4.0.0 (CVE-2025-54920, high), sent as github/advisory-database#13140.
  - `apache-flink-libraries` from 1.15.0 and before 1.20.4, 2.0.2, 2.1.2 and 2.2.1 (CVE-2026-35194, high), #13141.
  - `h2o` before 3.46.0.10 (CVE-2026-3960), #13142. pip-audit does report this one.

## [0.108.0] - 2026-12-22

### Added
- Alerts about another product are filtered, with the reason shown. 14 records in PyPI's advisory
  database name the wrong package: pip-audit reports a bug in Selenium Server, which is Java, for
  the `selenium` bindings, and bugs in the Avro Java SDK for `avro`. The others are for `black`,
  `dask`, `langgraph`, `apache-airflow`, `couchbase`, `dagster-ge` and `casdoor`
  ([docs](docs/wrong-packages.md)).
- `corrections/wrong_packages.py` checks each of those records against the published releases.

### Changed
- The Black correction (GHSA-3936-cmfr-pm3m) links to #13136, which replaces #13135. The range is the
  same, 24.1.1.

## [0.107.4] - 2026-12-23

### Fixed
- The correction for Black's GHSA-3936-cmfr-pm3m started at 24.2.0, one release late. The code is in
  24.1.1 too, so depquiet did not report that release. For the other 20 corrections that move a
  range's start to a given release, the release just before was checked: none of them was wrong.

## [0.107.3] - 2026-12-22

### Added
- Four corrections for MindsDB (GHSA-fr9q-rgwq-g5r5, GHSA-q9r8-89xr-4xv4, GHSA-7vhh-gfjc-x8rm and
  GHSA-7vhj-pfwv-hx3w). GitHub's ranges end at 24.9.2.1, the latest release on the day they were
  published. The same `pickle.loads` calls are in all 93 later releases up to 26.0.1. They need the
  BYOM feature, which is off by default.

## [0.107.2] - 2026-12-22

### Fixed
- OSV's `limit` event ends a range: `introduced: 3.0.0, limit: 4.0.0` no longer covers 4.0.0 and later.
  No reviewed GitHub advisory uses it for versions today; it is the event that could say "affected
  below 4.0.0, no patched version" ([docs](docs/advisory.md#ranges-that-lost-their-end)).

## [0.107.1] - 2026-12-22

### Fixed
- Scans that use OSV.dev (Go, Rust, PHP, Ruby and others) raised alerts for releases GitHub's own
  advisory leaves out. backpack/crud 7.1.29 was "action required" for an advisory fixed in 7.0.35:
  GitHub's OSV record had lost the end of an older range. These alerts are now filtered, with the
  reason shown, unless another record of the same CVE flags the version.

### Added
- `depquiet advisory` reports a range whose end the OSV record lost (`end-lost`) and a fixed version
  another range of the advisory still flags (`fix-still-flagged`). A reader of the
  article about the command suggested checking that the fixed version is outside the range.

## [0.107.0] - 2026-12-22

### Added
- `depquiet advisory <ID|FILE>`: which published versions a security advisory really flags, for
  maintainers before or after publishing. It reports a package the registry does not have, a
  range no version is in, a fix that was never published, and Go versions no commit has. Reads
  npm, PyPI, crates.io, RubyGems, Go, Packagist and Maven Central
  ([docs](docs/advisory.md)).

### Fixed
- Versions are ordered as each ecosystem's own tools do. Maven puts unknown qualifiers after the
  release (`2.9.0.pr1`, `32.0.0-jre`), RubyGems reads `7.0.0-rc3` as `7.0.0.pre.rc3`, npm, Cargo and
  Go put `2.2.7-patch.1` before `2.2.7` and `rc10` before `rc9`, and Cargo's build metadata
  (`111.28.2+1.1.1w`) no longer makes a version unreadable. The corrected ranges shown in a
  scan and the checks behind them use the same order.

## [0.106.39] - 2026-12-22

### Added
- Six corrections for Go advisories whose range or path matches nothing Go can install. MinIO's
  GHSA-2pxw-r47w-4p8c (high, exploited according to CISA), GHSA-w23q-4hw3-2pp6 (high) and
  GHSA-xh8f-g2qw-gcm7, OpenShift's GHSA-92hx-3mh6-hc49 (high) and devfile's GHSA-84xv-jfrm-h4gm
  give a date with no commit; Zitadel's GHSA-mwmh-7px9-4c23 (high) uses a `/v2` path that does not
  exist (github/advisory-database#13105 to #13110).
- `corrections/go_versions.py` reports dates with no commit, and `corrections/pr_audit.py` lists
  the open pull requests in which GitHub's form dropped part of the advisory's CVSS.

## [0.106.38] - 2026-12-22

### Fixed
- `depquiet scan` checks Go pseudo-versions (`v1.9.2-0.20240724181030-49c756d77483`) and
  `+incompatible` versions against the advisory range corrections. It used to skip them without
  saying so, because it could not order them.

### Added
- Six corrections for Go advisories that name a version that does not exist: Grafana's
  GHSA-q53q-gxq9-mgrj and GHSA-3px7-c4j3-576r (high), GHSA-9j65-rv5x-4vrf and GHSA-crvv-6w6h-cv34,
  whose ranges match no real version, and Tinyauth's GHSA-3q28-qjrv-qr39 (high) and
  GHSA-xg2q-62g2-cvcm, which still flag the fixed one (github/advisory-database#13096 to #13101).
- `corrections/go_versions.py` finds them, weekly.

### Changed
- GitHub applied the Scrapy (GHSA-h7wm-ph43-c39p), Coraza (GHSA-w253-m66g-rx24) and http4k
  (GHSA-p28p-j94q-pg32) corrections.

## [0.106.37] - 2026-12-22

### Changed
- GitHub applied seven corrections on December 21: Handlebars' GHSA-2w6w-674q-4c4q (critical),
  GHSA-xhpv-hc6g-r9c6, GHSA-xjpj-3mr7-gcpf, GHSA-2qvq-rjwj-gvw9 and GHSA-xw65-4hp5-5hc7, gix's
  GHSA-q54r-jf2p-rfr2 and LiquidJS's GHSA-9r5m-9576-7f6x. `depquiet scan` no longer reports them
  as open corrections, since scanners that read GitHub's data now cover those releases.

## [0.106.36] - 2026-12-20

### Added
- Corrections for Argo CD's gitops-engine GHSA-274v-mgcv-cm8j (the v0.7.1 tag was left out and the
  fixed pseudo-version was malformed; github/advisory-database#12978, golang/vulndb#7164) and
  ydb-go-sdk's GHSA-q24m-6h38-5xj8 (3.48.5 has the same code as 3.48.6; #12979,
  golang/vulndb#7165). The late-ranges study counts 29 and finishes the Go database candidates.

## [0.106.35] - 2026-12-20

### Added
- Corrections for three Go advisories found by running the late-range check over the Go
  vulnerability database, each also suggested there: chi's GHSA-vrw8-fxc6-2r93 leaves out
  `github.com/go-chi/chi` v1.5.1 to v1.5.5 (github/advisory-database#12973, golang/vulndb#7161);
  rke's GHSA-6gr4-52w6-vmqx (critical) starts at 1.4.18 and 1.5.9 instead of 0.2.0 and 1.5.0
  (#12974, golang/vulndb#7162); Coraza's GHSA-w253-m66g-rx24 starts at 3.0.4 instead of 3.0.0
  (#12975, golang/vulndb#7163). The late-ranges study gains a section on the Go and Rust databases.

## [0.106.34] - 2026-12-20

### Added
- Correction for joi's GHSA-6w3j-5fw6-r9vr (github/advisory-database#12965): the `joi` range
  starts at 17.2.0, but npm `joi` 17.1.1 has the same `lib/messages.js`. The late-ranges study
  now counts 25 corrections.

## [0.106.33] - 2026-12-19

### Added
- Correction for lodash's GHSA-r5fr-rjxr-66jc (high, code injection through `_.template`
  imports key names; github/advisory-database#12946): the range starts at 4.0.0, but the same
  `Function(importsKeys, ...)` call is in lodash from 1.0.0 and in every release of lodash-es,
  lodash-amd and lodash.template. Those older releases already get alerts from
  GHSA-35jh-r3h4-6jhm. The late-ranges study now counts 24 corrections.

## [0.106.32] - 2026-12-19

### Added
- NukeViet GHSA-ccf2-6mf6-j78j also affects 4.0.00 to 4.5.14 (github/advisory-database#12945),
  found by `introduced_late_tag.py`.
- `corrections/introduced_late_tag.py`: the late-range check for Maven, Packagist and NuGet,
  read from release tags. The weekly *fixed in release* workflow runs it over the last 30 days.
- Study `research/2026-12-late-ranges`: 22 advisories whose range starts too late, how they were
  found, the patterns behind them and the candidates that were not errors.

## [0.106.31] - 2026-12-19

### Added
- yamux GHSA-3999-5ffv-wp2r also affects 0.11.0 to 0.12.1, and Chainguard kaniko
  GHSA-6rxq-q92g-4rmf affects v1.25.0 to v1.25.3 too (github/advisory-database#12932, #12933).

### Changed
- gix GHSA-q54r-jf2p-rfr2 is marked confirmed by the maintainer: gitoxide's maintainer approved
  the correction on the pull request (github/advisory-database#12919).

## [0.106.30] - 2026-12-18

### Added
- django-cms GHSA-m7hp-ffpv-6jhv also affects 3.4.0 to 3.11.11 (github/advisory-database#12926),
  found by running `introduced_late.py` over the whole advisory history.

### Fixed
- `introduced_late.py` no longer reports a fixed release of an older line as left out: over the
  whole history it listed Mongoose 8.24.15, Kyverno 1.15.20 and net-imap 0.3.10, which their
  advisories cover as fixed releases of 8.x, 1.15 and 0.3.
- `introduced_late.py` reads every entry an advisory has for the same package before calling
  an older release left out: Vaadin's GHSA-25pm-c39m-65gr lists each release line as its own
  entry, and its first weekly run reported 25.0.13, which another entry covers.

## [0.106.29] - 2026-12-18

### Added
- Two corrections found by `introduced_late.py`: NLTK GHSA-pcm8-fqjx-rvx8 (every release before
  3.10.4) and Apollo Router GHSA-m5q4-q9rr-m3vr (1.53.0 to 1.61.13)
  (github/advisory-database#12921, #12922).

## [0.106.28] - 2026-12-18

### Added
- `corrections/introduced_late.py` finds advisories whose range starts too late: it reads the
  lines the fix removes and checks whether the newest stable release below the range's start
  already has them, in the published package. It finds again the Litestar, flyto-core,
  Handlebars, glob-parent, node-tar, Authlib and gix corrections made by hand; the weekly
  *fixed in release* workflow now runs it over the last 30 days of advisories, and
  `introduced_late_checked.json` records the candidates checked by hand.

## [0.106.27] - 2026-12-18

### Added
- Three corrections whose range starts too late: node-tar GHSA-rgjp-p5j7-w36x (from 3.0.0),
  Authlib GHSA-7wc2-qxgw-g8gg (from 1.6.0) and gix GHSA-q54r-jf2p-rfr2 (from 0.63.0)
  (github/advisory-database#12917-#12919).

## [0.106.26] - 2026-12-18

### Added
- glob-parent GHSA-ww39-953v-wcq6 (high): the range starts at 4.0.0, but 3.1.0 already runs the
  same ReDoS regex inline; commit 4a80667 only hoisted it into the `enclosure` variable
  (github/advisory-database#12916).

## [0.106.25] - 2026-12-18

### Added
- Five Handlebars corrections whose range starts at 4.0.0 though 3.x has the same code:
  GHSA-2w6w-674q-4c4q (critical), GHSA-xhpv-hc6g-r9c6 and GHSA-2qvq-rjwj-gvw9 (from 3.0.0), and
  GHSA-xjpj-3mr7-gcpf and GHSA-xw65-4hp5-5hc7 (every release)
  (github/advisory-database#12911-#12915).

## [0.106.24] - 2026-12-18

### Added
- Eight corrections whose range starts too late, so older releases with the same vulnerable
  code are left out: Litestar GHSA-2p2x-hpg8-cqp2, GHSA-hm36-ffrh-c77c and GHSA-vxqx-rh46-q2pg
  (every release from 1.0.0a0), flyto-core GHSA-h9f9-h6gm-wc85 (from 2.5.0),
  soroban-fixed-point-math GHSA-x5m4-43jf-hh65 (from 1.0.0), mistune GHSA-ccfx-mfmx-2fx9 (from
  3.0.0rc4) and GHSA-6269-cqxg-mhhv (from 2.0.0a1), and Black GHSA-3936-cmfr-pm3m (24.2.0)
  (github/advisory-database#12901-#12908).

## [0.106.23] - 2026-12-18

### Changed
- MLflow's GHSA-gqch-g4w5-7qcw is marked merged: GitHub now lists it under PyPI `mlflow`
  instead of npm (github/advisory-database#12756). depquiet stops adding its own warning
  for it, since GitHub's data now covers it.



## [0.106.22] - 2026-12-18

### Changed
- The module path list drops Git LFS's GHSA-6pvw-g552-53c5: GitHub now lists
  `github.com/git-lfs/git-lfs` up to 2.13.3 and `github.com/git-lfs/git-lfs/v3` from 3.0.0 to
  3.7.1, as Git LFS's own advisory does (github/advisory-database#12710).



## [0.106.21] - 2026-12-18

### Changed
- The module path list drops five advisories that GitHub fixed after the corrections sent in
  December: OpenList GHSA-h6cj-26g5-67fv, chi GHSA-rjr7-jggh-pgcp, Zarf GHSA-hcm4-6hpj-vghm,
  juju/utils GHSA-h34r-jxqm-qgpr and Argo CD GHSA-87p9-x75h-p4j2 now name the module itself
  (github/advisory-database#12721, #12736, #12740, #12741 and #12750). `docs/module-paths.md`
  marks them as applied.

### Added
- `fixed_in_release.py --many` checks advisories that cite 2 to 6 fix commits (often one per
  release line). A fixed release is reported only when every cited commit says it lacks the
  fix; a commit that is in it, or cannot be judged, clears the entry.

## [0.106.20] - 2026-12-17

### Added
- Two Maven corrections found by `fixed_in_tag.py` (github/advisory-database#12881 and
  #12882): http4k's GHSA-p28p-j94q-pg32 (high) calls the public `http4k-security-digest`
  5.42.0.0, from 2024, fixed, but no public 5.x release has the fix (5.42.0.0 to 5.47.0.0
  are affected); protobuf-maven-plugin's GHSA-j2pc-v64r-mv4f says 3.10.2, but the fix first
  ships in 3.10.3.

### Added
- `corrections/fixed_in_tag.py`: checks Maven, Packagist and NuGet advisories against the
  release tag of the fixed version, in the fix commit's repository, and reports a tag that
  has neither the fix commit nor most of its lines. Run weekly after `fixed_in_release.py`.
  `fixed_in_release.py` now also compares Java, Kotlin, Scala, Groovy, PHP and C# files.

## [0.106.19] - 2026-12-17

### Added
- Four advisories found by `fixed_in_release.py` in Go and crates.io and checked by hand
  (github/advisory-database#12877 to #12880): LF Edge eKuiper's GHSA-rj4j-2jph-gg43
  (critical) says fixed in 2.3.0, but the fix first ships in 2.3.1; Mattermost Calls'
  GHSA-gmx5-frv9-9m9f says 1.10.0, which its CVE lists as affected, fixed in 1.11.0; PinchTab's
  GHSA-j65m-hv65-r264 says 0.8.5, but the module proxy's v0.8.5 predates the fix (the GitHub tag
  was moved afterwards), fixed in 0.8.6; GHSA-hfpq-x728-986j (high) names the `netavark` crate
  for a bug in `aardvark-dns`.

### Changed
- `fixed_in_release.py` also reads Go modules (from the module proxy, with the package path
  resolved to its module), crates.io crates and RubyGems gems. It reads each package's
  release list once per run, asks the Go proxy only for the release times it needs, and
  skips a Go module zip over 80 MB before downloading it.

## [0.106.18] - 2026-12-17

### Added
- Three 2025 advisories whose fixed version lacks the fix, checked against the published
  wheels (github/advisory-database#12873 to #12875): OpenStack Ironic's GHSA-q3m2-crgq-5p3q
  copies OSSA-2025-001's 24.1.3, 26.1.1 and 29.0.1, releases that came out before the fix,
  which first ships in 24.1.4, 26.1.2 and 29.0.2; SGLang's GHSA-9w53-xr52-mwgj says 0.5.4, but
  the fix first ships in 0.5.4.post1; pyLoad's GHSA-cjjf-27cc-pvmv (high) says 0.5.0b3.dev91,
  but the fix first ships in 0.5.0b3.dev94.

### Changed
- `fixed_in_release.py` skips a cited commit that merges the main branch into a feature
  branch: its diff is the main branch's work, not the fix.

## [0.106.17] - 2026-12-17

### Added
- Three more advisories whose fixed version lacks the fix, found by `fixed_in_release.py`
  and checked against the published wheels: pyLoad's GHSA-r44w-v6gf-x3p6 (high, API-key cache
  authentication bypass) says 0.5.0b3.dev101, but the fix first ships in 0.5.0b3.dev102;
  changedetection.io's GHSA-mw8m-398g-h89w (reflected XSS) says 0.53.7, but the fix first ships
  in 0.54.1; MLflow's GHSA-46r5-x6jq-v8g6 says 3.11.0rc0, but the fix first ships in 3.11.0rc1
  (github/advisory-database#12870 to #12872).
- `corrections/fixed_in_release.py` and a weekly *fixed in release* workflow. For recent
  GitHub advisories on PyPI and npm that cite one fix commit, it reads the commit and the
  published package of the version the advisory calls fixed, and lists the ones whose fix
  came after that release, or whose fixed release lacks the lines the fix adds. It finds again
  the Signal K, ExecuTorch, MLflow, Streamlit and scim-patch corrections made by hand.

## [0.106.16] - 2026-12-17

### Added
- Three critical ExecuTorch (PyTorch) advisories say fixed in 0.7.0, but 0.7.0 has none of
  the three fixes. GHSA-84m3-f99p-cqx5 (CVE-2025-30405): the `HierarchicalAllocator`
  overflow check is missing from the 0.7.0, 1.0.0 and 1.0.1 wheels and first ships in 1.1.0.
  GHSA-hj95-mhgf-jxc4 (CVE-2025-30404): the `allocate()` overflow check first ships in 1.0.0.
  GHSA-xc7w-r669-48pf (CVE-2025-54951): the tensor dimension check is in v1.0.0-rc1, not
  v0.7.0. depquiet now reports `executorch` below those releases, matching
  github/advisory-database #12867, #12868 and #12869.

## [0.106.15] - 2026-12-17

### Added
- Three advisories whose fixed version does not contain the fix, checked against the
  published packages. Signal K Server's GHSA-93jc-vqqc-vvvh (high, code execution through
  the app store) says 2.9.0, from 2024; the fix commit is from December 2025 and first ships
  in 2.19.0-beta.5, so depquiet now reports `signalk-server` below it
  (github/advisory-database #12866). NestJS's GHSA-wf42-42fg-fg84 says
  `@nestjs/platform-fastify` 11.1.16; the fix is in `@nestjs/core` 11.1.17, and depquiet now
  reports `@nestjs/core` below it (someone else's #12393). MLflow's GHSA-65h7-c7c4-mghx says
  3.9.0; the webhook SSRF check first ships in 3.10.0 (someone else's #10800).

### Fixed
- A missing comma in the corrections list of `corrections/README.md`.

## [0.106.14] - 2026-12-16

### Added
- DbGate's GHSA-h535-j5hr-mv56 (zip slip in archive unzip) names npm `dbgate`, which stopped
  at 5.5.7-alpha.33 in 2024; the vulnerable `unzipDirectory.js` ships in `dbgate-api` (7.1.8
  has it, 7.1.9 fixes it), which `dbgate-serve` pins. depquiet now reports `dbgate-api` below
  7.1.9, matching github/advisory-database #12827.
- Microsoft APM's GHSA-q5pp-gvjg-h7v4 names PyPI `apm`, an unrelated Ansible tool; the package
  is `apm-cli`. depquiet now reports `apm-cli` from 0.5.4 below 0.13.0, matching someone
  else's github/advisory-database #9338.

## [0.106.13] - 2026-12-16

### Added
- The other 20 reviewed FUXA advisories that name only npm `fuxa-server` (7 of them
  critical), matching github/advisory-database #12777 to #12796: depquiet now reports
  `@frangoteam/fuxa` and `@frangoteam/fuxa-min`, the packages FUXA is installed from, in each
  advisory's range. Three of them (GHSA-w86f-rf9w-h3x6, GHSA-8ghr-w65f-j3qr,
  GHSA-h9fj-c2qr-76g2) stopped at `fuxa-server`'s only release; the fix is in 1.3.2, and
  `@frangoteam/fuxa-min`, whose latest release is 1.3.1, has none. In six of those pull
  requests GitHub's suggestion form dropped a CVSS threat metric; depquiet keeps the
  advisory's original severity.

## [0.106.12] - 2026-12-16

### Added
- FUXA's GHSA-32cc-x95p-fxcg (critical, unauthenticated RCE through the default JWT secret)
  names only npm `fuxa-server`, which had a single release in 2023. FUXA is installed as
  `@frangoteam/fuxa` or `@frangoteam/fuxa-min`, which ship the same server code (the
  `fuxa-min` server files are identical to `fuxa`'s in 1.2.10), so GitHub alerts neither.
  depquiet now reports both below 1.2.10, matching github/advisory-database #12776. FUXA's own
  repository advisories name `@frangoteam/fuxa`; 20 more reviewed FUXA advisories name
  `fuxa-server`.

### Fixed
- The corrections table in `corrections/README.md` said Maven 3; the data has 5.

## [0.106.11] - 2026-12-16

### Added
- OpenStack Ironic's GHSA-54w4-233h-x86g (iDRAC driver) names `ironic-python-agent`, whose
  releases never reached the advisory's versions, so every one of them is flagged while no
  `ironic` user is alerted. depquiet now reports PyPI `ironic` in the four ranges of
  OSSA-2026-010 (>=17.0.0 <26.1.6, >=27.0.0 <29.0.5, >=30.0.0 <32.0.1, >=33.0.0 <35.0.1),
  matching github/advisory-database #12775.

## [0.106.10] - 2026-12-16

### Fixed
- The Backend.AI correction (GHSA-ww28-4m4v-cq4j) kept the advisory's `backend.ai` entries,
  copied from github/advisory-database #12697 before its author asked to drop them. The
  `backend.ai` wheel is a one-file meta-package with no sign-up code, so the published OSV
  record now lists only `backend.ai-manager`. What `depquiet scan` reports does not change.

## [0.106.9] - 2026-12-16

### Added
- Apache Airflow's GHSA-46c3-5xc5-wwhv (CVE-2024-45784, secrets in task logs) names PyPI
  `airflow`, a 2018 placeholder, so GitHub alerts no `apache-airflow` user; depquiet now
  reports `apache-airflow` below 2.10.3, matching github/advisory-database #10136.
- Backend.AI's GHSA-ww28-4m4v-cq4j (critical, sign-up without authentication) names only the
  `backend.ai` meta-package, last released in 2022; the fix is in `backend.ai-manager`.
  depquiet now reports `backend.ai-manager` below 25.15.6, and from 25.16.0rc1 below 25.19.0
  (25.19.0rc1 was never published), matching github/advisory-database #12697. The release
  tags that contain the fix commits were checked independently.

## [0.106.8] - 2026-12-16

### Fixed
- 0.106.7's correction was itself wrong, and is undone. It read pull requests that changed
  only `uv.lock` in repositories configured with `package-ecosystem: "pip"` as `pip` version
  updates. They are security updates: they sit on `dependabot/uv/` branches, and security
  updates are a repository setting, separate from `dependabot.yml`. Every `dependabot/pip/`
  version-update pull request checked (microsoft/magentic-ui, superdesigndev/treg, an
  Azure-Samples accelerator) changed `pyproject.toml` only, grouped or not, and
  dependabot-core's python package manager has no `uv.lock` support. So `--dependabot-check`
  and `depquiet org` again flag every `uv.lock` covered only by `pip`, and the message now says
  version updates never refresh it while security updates can, for packages with an alert.
  README and the org-scan study corrected the same way, with a note.

## [0.106.7] - 2026-12-16

### Fixed
- The Dependabot check said a `uv.lock` covered only by `package-ecosystem: "pip"` is never
  refreshed. That was wrong: ungrouped `pip` updates do change `uv.lock`, one package per pull
  request (superdesigndev/treg, microsoft/magentic-ui, and a single update in an Azure-Samples
  accelerator). Only grouped `pip` updates were seen to edit `pyproject.toml` and leave
  `uv.lock` as it was (EverOS, that accelerator), and after EverOS switched to `"uv"` its
  grouped updates changed `uv.lock`. `depquiet --dependabot-check` and `depquiet org` now flag
  only a `uv.lock` whose `pip` block uses `groups:`, and say what was observed. The README,
  the org-scan study and the upstream-PR table are corrected the same way.

## [0.106.6] - 2026-12-16

### Fixed
- PyPI versions in advisory ranges are now compared in PEP 440 order, as pip compares them.
  depquiet used semver order for every ecosystem, which told `2.0.0-beta.23` from
  `2.0.0b23` and put `1.0.dev5` after `1.0a1`. That changed which pre-releases the
  corrections check and the lockfile range check reported, and made the weekly registry
  check report khoj's GHSA-62mm-xwmv-crhg as covering no release (it covers 2.0.0b23 to
  2.0.0b25). The new comparator matches the order of pip's `packaging` on 4,235 real
  release versions of 15 packages; a local label (`+cpu`) still counts as its release.
  Other ecosystems keep their order.

## [0.106.5] - 2026-12-16

### Added
- A third OneUptime correction, the critical GHSA-p5g2-jm85-8g35 (github/advisory-database
  #12769): depquiet now reports `@oneuptime/common` below 10.0.23 for it.

## [0.106.4] - 2026-12-16

### Added
- Corrections for two OneUptime advisories that name npm `oneuptime`, the project's old JS
  SDK, instead of `@oneuptime/common`, where the code ships (github/advisory-database #12770
  and #12771): depquiet now reports `@oneuptime/common` below 10.0.23 (GHSA-wvh5-6vjm-23qh)
  and below 10.0.34 (GHSA-gcg3-c5p2-cqgg).
- Exiv2's GHSA-38h4-fx85-qcx7 uses libexiv2's versions for the PyPI `exiv2` package; depquiet
  now reports the wheels that bundle libexiv2 0.28.1 to 0.28.4 (0.16.0, 0.16.3, 0.17.0 to
  0.17.2), matching github/advisory-database #12323.

## [0.106.3] - 2026-12-16

### Added
- Corrections for two critical Enclave sandbox escapes, GHSA-grmc-r8vw-226r and
  GHSA-6mpw-63xj-mghh (github/advisory-database #12767 and #12768). They name only
  `enclave-vm`, which stopped at 2.7.0 when the package was renamed; depquiet now reports
  `@enclave-vm/core` below 2.15.0, the release whose published code has the fix.
- `corrections/registry_names.py` and its weekly workflow, which found them.

## [0.106.2] - 2026-12-16

### Added
- Four advisory corrections sent to GitHub (#12756 to #12759), each checked against the
  published releases. depquiet now reports locked `mlflow` releases below 3.15.0 for
  GHSA-gqch-g4w5-7qcw (the advisory names npm `mlflow`, an unrelated Node.js client) and
  `llama-index-vector-stores-duckdb` below 0.3.1 for GHSA-6mcc-q3mg-3qg6 (its range uses
  llama-index's version numbers). The praisonaiagents and pyload-ng corrections only fix the
  fixed version, so they add no alert.

## [0.106.1] - 2026-12-16

### Fixed
- The text report's last line said verdicts never come from whether your code calls the
  vulnerable function. For a govulncheck report they do: it now says govulncheck's analysis
  decided them.

## [0.106.0] - 2026-12-16

### Added
- `govulncheck -format json` output on `--stdin`. depquiet uses govulncheck's call graph for
  Go findings in place of its own import scan: a called vulnerability is an action with its
  call path, an imported package with no call is kept for review, and a required module whose
  vulnerable packages nothing imports is filtered as unreachable. Package- and module-level
  scans are never read as "not called" or "not imported". Tested on real output from
  golang.org/x/vuln v1.11.0's golden tests (source, package, module, binary and stdlib).

## [0.105.1] - 2026-12-15

### Fixed
- 0.105.0 still counted a module that `go.sum` lists and `go.mod` does not require, at its
  `go.sum` version. Since Go 1.17 a `go.mod` lists every module the build uses, so such a
  module is not built: Tencent/WeKnora's `go.sum` keeps hashes for nats-server 2.5.0, which no
  `go.mod` there requires, and depquiet reported a critical advisory for it. A `go.mod` with
  `go 1.17` or later now decides alone; only an older one, or none, lets `go.sum` add modules.
  Argo CD now reads 313 modules (390 in 0.105.0, 1,002 before).

## [0.105.0] - 2026-12-15

### Fixed
- Go projects were scanned at every version in `go.sum`, which is no lockfile: it keeps hashes
  for every module version the build looked at, and its `/go.mod` lines are versions whose
  `go.mod` alone was read, never compiled. Argo CD's `go.sum` gave 1,002 module versions; the
  build uses 390. Alerts for versions a project does not build were reported as findings.
  depquiet now takes each module at the version the `go.mod` beside it requires (after its
  `replace` lines; a replacement by a local directory drops the module), and a module `go.mod`
  does not name at the highest version whose code `go.sum` holds. `depquiet org` reads the
  `go.mod` beside each `go.sum`.

## [0.104.7] - 2026-12-15

### Added
- Three more Go module path corrections sent to GitHub: sigstore timestamp-authority/v2, Evmos
  (tharsis/evmos/v2) and mattermost-server/v6, the last one named by no database before
  (github/advisory-database#12752 to #12754). 35 Go path corrections are sent.

## [0.104.6] - 2026-12-15

### Added
- Two more Argo CD corrections and one for Kubernetes sent to GitHub
  (github/advisory-database#12749 to #12751). 32 Go path corrections are sent.

## [0.104.5] - 2026-12-15

### Added
- A Juju maintainer approved the juju/utils correction (#12741); the scan says so. Three Go
  path corrections are confirmed by the package's maintainer.

## [0.104.4] - 2026-12-15

### Added
- Four more Argo CD corrections sent to GitHub (github/advisory-database#12745 to #12748).
  29 Go path corrections are sent.

## [0.104.3] - 2026-12-15

### Added
- Three critical Argo CD corrections sent to GitHub, each adding argo-cd/v2 for every range
  (github/advisory-database#12742 to #12744). 25 Go path corrections are sent.
- A Zarf maintainer approved the Zarf correction (#12740); the scan says so.

## [0.104.2] - 2026-12-15

### Added
- Four more package path corrections sent to GitHub: the Incus client, Caddy, Zarf and juju
  utils (github/advisory-database#12738 to #12741). 22 Go path corrections are sent.

## [0.104.1] - 2026-12-15

### Fixed
- The package path list no longer names a module for an advisory about a command
  (`github.com/lxc/incus/v6/cmd/incusd`, `k8s.io/kubernetes/cmd/kubelet`). A command is a
  `package main` that nothing can import, so no project that locks the module has its code,
  and every user of the module's library packages (an Incus client) was told about a daemon's
  flaw. 23 advisories left the list; 17 remain.

## [0.104.0] - 2026-12-15

### Added
- A Go advisory that names a package (`golang.org/x/net/html`, `github.com/lxc/incus/v6/cmd/incusd`)
  says where the vulnerable code is, so the scan now says whether the project's own `.go` files
  import that package: "Your code imports golang.org/x/net/html." or "No .go file here imports
  it; a dependency still may." The finding is kept either way (`"imported"` in `--json`). An
  Incus client user, for example, sees that its code does not import the daemon an advisory is
  about.

## [0.103.2] - 2026-12-15

### Added
- The two chi middleware corrections sent to GitHub (github/advisory-database#12736 and
  #12737), each adding the five chi modules, v1 to v5. 18 Go path corrections are sent.

## [0.103.1] - 2026-12-15

### Added
- Four package path corrections sent to GitHub, each adding the module beside the package the
  advisory names: golang.org/x/net (two), golang.org/x/crypto and github.com/yuin/goldmark
  (github/advisory-database#12731 to #12734). 16 Go path corrections are sent.

## [0.103.0] - 2026-12-15

### Added
- Go advisories that name a package instead of its module: 40 of GitHub's reviewed advisories
  name a path such as `golang.org/x/net/html` or `github.com/go-chi/chi/v5/middleware`, while a
  lockfile holds the module (`golang.org/x/net`). Every scan now reports a locked module release
  the range covers (`"kind": "package_path"`). The builder keeps an entry only when the named path
  is no module (a module nested in its repository is left alone), the module has releases in the
  range, and nothing names it. Among them: golang.org/x/net, golang.org/x/crypto, OpenTelemetry,
  chi v1 to v5, goldmark, Caddy, Argo CD, Kubernetes and Incus.
- A weekly workflow rebuilds the module path list from github/advisory-database and fails when
  an advisory joins or leaves it.

## [0.102.4] - 2026-12-15

### Added
- Four more Go module path corrections sent to GitHub: gotify/server/v2 (two) and
  pydio/cells/v4 (two), github/advisory-database#12726 to #12729. 12 are sent.
- An OpenList maintainer approved the OpenList/v4 correction (#12721); the scan says so.

## [0.102.3] - 2026-12-15

### Added
- Four more Go module path corrections sent to GitHub: imgproxy/v3, OpenList/v4, croc/v9 and
  sftpgo/v2 (github/advisory-database#12720 to #12723). 8 are sent.

## [0.102.2] - 2026-12-15

### Added
- Corrections sent to GitHub for four Go module path advisories (nats-server/v2, git-lfs/v3,
  bloom/v3, nakama/v3: github/advisory-database#12709 to #12712). A scan names the pull request
  beside the release it reports; `corrections/module_paths_sent.json` lists them.

## [0.102.1] - 2026-12-15

### Fixed
- The Go module path list had two wrong entries. An LXD advisory was read as one about Incus:
  `github.com/lxc/lxd` now serves Incus, a fork, and the builder followed the path its
  `go.mod` declares. It no longer does. Antrea releases from 2.5.2 were reported although
  GitHub's `< 2.5.2` bound ends the range; the builder and the scan now read that bound, as
  Dependabot does. The list is now 32 advisories on 23 modules; for 4 of them no database
  names the right module.
- The list builder no longer drops an entry silently when the Go proxy or OSV.dev fails: it
  retries, and stops if a failure persists. A release the proxy lists but cannot serve does
  not count.

## [0.102.0] - 2026-12-15

### Added
- Go advisories that name the wrong module path. 33 of GitHub's reviewed advisories give a
  range of major 2 or later under `github.com/foo/bar` when that major is published only as
  `github.com/foo/bar/v2`; matching is by exact path, so Dependabot reports those releases
  clean. Every scan now checks Go lockfiles against them, offline (`--no-corrections` skips
  it), and says whether the Go vulnerability database has the right module (it does for 27;
  for 6, no database does). The list is built by `corrections/module_paths.py`, which keeps an
  entry only when the Go proxy serves releases of the right module inside the range and their
  `go.mod` declares it. See docs/module-paths.md.

### Fixed
- Pre-releases with different labels sorted by their number first, so `3.0.0-rc3` came before
  `3.0.0-beta4`. The label now comes first (`M19` still sorts after `M2`).

## [0.101.0] - 2026-12-13

### Added
- Five critical Dgraph corrections (GHSA-p5rh-vmhp-gvcw, GHSA-mrxx-39g5-ph77,
  GHSA-95mq-xwj4-r47p, GHSA-vvf7-6rmr-m29q, GHSA-x92x-px7w-4gx4): GitHub's advisories leave out
  `github.com/hypermodeinc/dgraph/v24`, the module path of Dgraph 24.1.x. A lockfile on it is
  now flagged below 24.1.6, 24.1.8 or 24.1.9. 59 corrections are open.

## [0.100.0] - 2026-12-13

### Added
- boltz correction GHSA-fjm6-8xp2-4fwc (high): `mol.py` is byte-identical in 2.0.0 and 2.2.1,
  the latest, and no release has a fix. 54 corrections are open.

### Changed
- `--open-ranges` leaves out three more advisories read by hand (hickory-proto, a
  pytorch-lightning one and a vLLM one), with the reason in `open_ranges_checked.json`.

## [0.99.0] - 2026-12-13

### Added
- Two critical corrections from `--open-ranges` leads: smolagents GHSA-q9r5-6hrr-9ph7 (1.24.0
  still unpickles remote executor output, fixed in 1.25.0) and Ray GHSA-gx77-xgc2-4888 (token
  auth stayed off by default through 2.60.1, the default since 2.61.0). 53 corrections are open.

### Changed
- `--open-ranges` leaves out advisories read by hand that leave no vulnerable release out
  (`no_gap` in `corrections/open_ranges_checked.json`, with the reason for each).

## [0.98.0] - 2026-12-13

### Added
- Three critical sglang corrections, from `--open-ranges` leads. The advisories end at 0.5.12,
  but the two remote code execution sinks (CVE-2026-7304, CVE-2026-7301) are still in 1.0.0,
  the latest release, and the upload path traversal (CVE-2026-7302) was fixed only in 0.5.22.
  Checked in the wheels PyPI serves. 51 corrections are open now.

## [0.97.0] - 2026-12-13

### Added
- Two advisory corrections found from `--open-ranges` leads: torch GHSA-f4hp-rmr7-r7v8 (2.7.0 to
  2.9.1 lack the fix, first in 2.10.0) and liquidjs GHSA-9r5m-9576-7f6x (high; the 10.25.0
  tarball still has the vulnerable limiter, fixed in 10.25.1). 48 corrections are open now.

## [0.96.0] - 2026-12-13

### Added
- **`--open-ranges`** (and `depquiet org --open-ranges`): locked releases from the year after
  an advisory range that names no fix ended. Every scanner reports them clean, and sometimes
  the fix shipped releases later or never (the 13 corrections of December 12 and 13 were found
  this way). The list ships with depquiet (1,718 advisories in seven ecosystems, built by
  `corrections/open_ranges.py`), so the check is offline. It is off by default and gives leads,
  not findings: on 10 large organizations it listed 227 leads in 106 repositories, and the
  common case is a fix that shipped in the next release while the range was never updated
  ([docs/open-ranges.md](docs/open-ranges.md)).

## [0.95.0] - 2026-12-13

### Added
- Advisory correction for github.com/charmbracelet/wish (Go, critical): GHSA-xjvp-7243-rg9h ends
  at 1.4.7, but v1.4.8 is a docs-only release without the SCP path traversal fix, and no v1
  release has it. 46 corrections are open now.

### Fixed
- `depquiet org` no longer prints "Upgrade to ." for a correction that names no fixed release.

## [0.94.0] - 2026-12-12

### Added
- Advisory correction for locutus (npm, critical): GHSA-h86x-mv66-gr5q ends at 2.0.11, but the
  2.0.12 tarball on npm still has the vulnerable `escapeshellarg`; fixed in 2.0.13. 45
  corrections are open now.

## [0.93.1] - 2026-12-12

### Fixed
- `depquiet org --deep`: on a slow link a repository with several lockfiles could be reported
  "not checked", because each file's contents were fetched in its own request and the reads
  ran past the timeout (microsoft/vscode's nine lockfiles took over five minutes). They are
  now fetched in one request first.

## [0.93.0] - 2026-12-12

### Added
- **11 advisory corrections** (44 open now): advisories that name no fixed release, whose
  range ends at the release that was current when they came out. lmdb 0.98 to 2.0.0 (five
  CVE-2019-1622x advisories, fixed in 2.1.0), scrapy 2.16.0 to 2.19.0 (fixed in 2.20.0),
  flash-attn 2.8.3.post1, clearml 1.14.2, and mage-ai 0.9.74 to 0.9.76 (three advisories). Every
  scanner reports these releases clean; `depquiet scan` and `depquiet org` now flag them.

## [0.92.0] - 2026-12-12

### Fixed
- **Requirement files other than `requirements.txt` were not read by the advisory range
  check, the OSV fallback, the SBOM inventory or `--range-check`.** A project that keeps
  `requirements-prod.txt` or the `requirements/` folder layout (`base.txt`,
  `production.txt`) got its pip-audit scan, but a release an advisory's range leaves out went
  unreported. Those files are now read, with the same rule the pip-audit path uses:
  development files (`requirements-dev.txt`, `requirements/test.txt`) only when they are all
  the project has.
- `depquiet org --deep` reads the same files (development ones left out), after every
  lockfile under the per-repository cap. The study's first limit was this gap.

## [0.91.0] - 2026-12-12

Found by running `depquiet org --deep` over 85 large organizations: 13 of 5,149 repositories
came back "not checked". Each cause was a depquiet bug or a gap:

### Fixed
- **pnpm lockfiles with very long snapshot keys could not be read, in every scan.** YAML
  writes a key longer than 1,024 characters as an explicit key (`? key` / `: value`), and pnpm
  does so for deeply nested peer suffixes (hashicorp/design-system, cloudflare/cf,
  Shopify/checkout-sheet-kit-react-native). Those lockfiles now read package for package the
  same as a full YAML parser (2,830, 730 and 1,051 packages).
- `depquiet org`: a symlinked lockfile was read as its target path. GitHub serves a symlink as
  that path; the root check now reads the file it points to, and `--deep` leaves symlinks out
  (the target is listed under its own path).
- `depquiet org`: one unreadable lockfile (aws-lambda-web-adapter has a `package-lock.json`
  missing a comma, sailing-analytics one with a stray control character) no longer hides the
  repository's other lockfiles. It is listed under "Lockfiles that could not be read".
- `depquiet org`: an empty repository (no commit) is no longer "not checked".
- `depquiet org`: a 429 from GitHub's raw file host is retried, waiting as long as it asks.

### Changed
- `depquiet org --deep` reads the lockfiles from its tree-only clone with `git cat-file`
  instead of one download each: microsoft/vscode went from a rate limit to 9 lockfiles read in
  46 seconds.

## [0.90.1] - 2026-12-12

### Fixed
- `depquiet org --deep` stopped on a lockfile whose folder has a space in its name (a
  Microsoft repository has `1. Fabric/Fabric App/package-lock.json`): paths are now quoted.
  One repository that fails for any reason is now listed as not checked instead of stopping
  the scan of the whole organization.

## [0.90.0] - 2026-12-12

### Added
- `depquiet org --deep`: reads every lockfile in each repository, not only the root ones.
  Files are listed with a tree-only shallow clone (no file contents); lockfiles under test
  fixtures, `node_modules`, `vendor` and `third_party` are skipped, and at most 60 per
  repository are read. A finding names its lockfile. On redis (30 days), 24 repositories have
  a lockfile against 18 at the root.

## [0.89.0] - 2026-12-12

### Added
- `depquiet org OWNER`: the two checks scanners cannot do, across every active repository of a
  GitHub organization or user, read-only. It fetches each repository's root lockfiles and
  Dependabot config, then reports locked releases an advisory's range wrongly leaves out (the
  corrections depquiet ships) and `uv.lock` files Dependabot's `pip` ecosystem never refreshes.
  A repository whose files could not be fetched is reported as not checked, never as clean.
  `--days`, `--limit`, `--json`, `--fail-on-findings`. Lists repositories with GitHub's API and
  falls back to its search API when listing is refused. Done by hand on 54 organizations first;
  on redis (30 days) it reproduces that run in about 12 seconds.

## [0.88.1] - 2026-12-12

### Fixed
- `--dependabot-check` no longer treats a block with `open-pull-requests-limit: 0` as
  version updates: that is "security updates only" on purpose, so it is neither stalled nor a
  `uv.lock` left uncovered. Found on a Databricks repository set up that way.
- The test suite no longer reaches FIRST.org's EPSS API: eight tests did, and passed only
  because a failed lookup is handled. Tests of the lookup opt in with `epss_lookups`.

## [0.88.0] - 2026-12-12

### Added
- `--dependabot-check` says when a project has `uv.lock` but `.github/dependabot.yml` lists
  `package-ecosystem: "pip"` and not `"uv"`. GitHub's `pip` ecosystem covers pip, pip-compile,
  pipenv and Poetry, so Dependabot's version updates never refresh that `uv.lock`. Such a
  project is no longer called "stalled": the missing pull requests are explained. JSON:
  `uv_lock_not_covered`. Of 26 popular Python projects with version updates configured and
  fixable alerts (December 2026), 9 were set up this way; 3 of the 6 previously reported as
  stalled were among them.

## [0.87.0] - 2026-12-12

### Added
- A Python project is still scanned when pip-audit is not installed and OSV.dev cannot be
  reached: depquiet looks every exact pin in `uv.lock`, `poetry.lock` or pinned requirement
  files up in PyPI's advisory data (the data pip-audit reads by default). One failed lookup
  still means "not scanned"; versions PyPI does not have (local `+cpu` builds, private
  packages) are named as not audited. The report header says "via PyPI's advisory data".

### Fixed
- A scanner's error no longer starts mid-word when the tool printed its own deprecation
  warnings first: `warning:` lines are left out of the message.

## [0.86.0] - 2026-12-11

### Added
- `--dependabot-check` says when a stall is likely GitHub's automatic pause: a Dependabot pull
  request open for more than 90 days, which GitHub treats as inactivity and answers by pausing
  Dependabot, security updates included, until someone merges, closes or comments on one of its
  pull requests. The JSON report gains `oldest_open` and `likely_paused`. depquiet cannot see the
  repository's last interaction with Dependabot, so it says "likely", not "paused".

## [0.85.0] - 2026-12-11

### Added
- `--dependabot-check` (Action input `dependabot-check`): for each alert with a fixed release,
  whether Dependabot already has an open pull request for it, and whether Dependabot's version
  updates look stalled (scheduled in `.github/dependabot.yml`, yet no pull request for that
  ecosystem for three intervals and at least two weeks). Each ecosystem is read from its own
  `dependabot/<ecosystem>/` branches, so pull requests for GitHub Actions or a docs site do not
  hide stalled Python updates. Read-only; shown in the text report, the JSON report and the
  job summary.

### Changed
- The OSV feed marks merged and withdrawn corrections with `withdrawn`. NuGet joins the range
  check study (no correction found).

## [0.84.0] - 2026-12-11

### Added
- Advisory corrections for Apache Tomcat (CVE-2025-31651: 9.0.0-M1 to 9.0.75, 10.1.0-M1 to
  10.1.9 and 11.0.0-M1 left out) and Quarkus OIDC (CVE-2023-1584: 2.13.0 to 2.13.7 and
  2.14.0.CR1 to 2.16.12 left out).

### Fixed
- Maven versions sort as Maven sorts them: "M19" after "M2", and "Final", "GA" and
  "RELEASE" equal to the release. Before, depquiet could report Tomcat milestones and
  Quarkus ".Final" releases as left out of a range that covers them.

### Changed
- Six corrections are withdrawn because the releases they add were never published on the
  registry: nukeviet (two) and dolibarr on Packagist, gogs (three) on the Go proxy. A weekly
  check now verifies every open correction against its registry. GitHub merged the AVideo
  and Skipper corrections. The feed has 47 entries: 8 merged, 6 closed, 33 still reported.

## [0.83.0] - 2026-12-10

### Added
- `gradle.lockfile` is read, so Gradle projects get the OSV scan and the corrections check.
- Three advisory corrections for Maven (Jakarta EL, OpenCMS, DolphinScheduler): 45 in the
  feed, 39 of them still waiting for GitHub.

## [0.82.3] - 2026-12-09

### Added
- Five more advisory corrections (Airflow, showdoc, TastyIgniter, NukeViet, AVideo): 42 in
  the feed, 36 of them still waiting for GitHub.

## [0.82.2] - 2026-12-09

### Changed
- The advisory corrections are licensed CC BY 4.0, like the GitHub Advisory Database they
  build on. GitHub merged the reply-from correction, so depquiet no longer reports it.

## [0.82.1] - 2026-12-09

### Fixed
- The advisory corrections include Dolibarr's GHSA-7fg5-vc77-69fp (16.0.0 to 23.0.1 are left
  out). GitHub's form saved that correction as a new file, so the first build missed it.

## [0.82.0] - 2026-12-09

### Added
- Every scan checks the project's lockfiles against the advisory ranges the range study
  found wrong (`corrections/`): 36 corrections sent to GitHub's advisory database, each
  checked by hand against the fix commit. A locked release that a correction covers and
  GitHub's range leaves out is named, with the release to upgrade to and the pull request.
  Offline: the corrections ship with depquiet. Merged corrections are skipped, `--no-corrections`
  turns the check off, and `--json` lists the matches under `advisory_corrections`.
- The corrections are published as OSV records (`corrections/osv/`, one per advisory, and
  `all.zip`), with GitHub's own range beside the corrected one. The weekly advisory watch
  reports which ones GitHub merged or closed.

## [0.81.0] - 2026-12-08

### Added
- `--range-check` reads `package-lock.json` (lockfile v2 or v3): each pinned registry
  package's tarball, placed at its folder in the repository (`repository.directory`), when
  the package's repository is the fix commit's. Many npm packages publish built code, which
  leaves nothing to compare: of 158 npm advisories from 2025 and 2026 ending at a
  `last_affected` release, 29 could be compared; none left out a release with the code.

### Fixed
- An archive larger than 80 MB was cut off and then read as a broken tarball (an uncaught
  `EOFError`); it is now not read at all.
- The `range-check` input of the GitHub Action said a temporary environment is synced from
  uv.lock; since 0.79.0 nothing is installed.

## [0.80.0] - 2026-12-06

### Fixed
- 0.79.0 skipped a record whenever another record of the same vulnerability covered the
  release. That is right for a PYSEC or RUSTSEC record that GitHub's record covers, but
  wrong the other way around: Dependabot reads only GitHub's records. The benchmark caught
  it. wasmtime 41.0.3 was no longer reported, although GHSA-243v-98vx-264h still leaves it
  out, because RUSTSEC-2026-0021 covers it. A GitHub record is now reported again in that
  case, naming the record that covers it (`covered_by`, and "RUSTSEC-2026-0021 does cover
  it: tools that read only GitHub's advisories (Dependabot) miss it.").
- A local build not on PyPI (torch `2.10.0+cpu`) is read from its release's wheel instead
  of being named as unreadable.

### Added
- `--range-check` reads wheels over 60 MB (torch, tensorflow) without downloading them: the
  zip index and the files the fix commit changes are fetched with HTTP range requests. For
  torch 2.10.0, 1.5 MB of a 75 MB wheel, in half a second. A server that refuses ranges
  leaves the release named in a warning, never called clean. The weekly watch reads them the
  same way.

## [0.79.0] - 2026-12-05

### Changed
- `--range-check` no longer installs anything for Python. Without a `.venv`, it reads the
  releases the lockfile pins (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `==` pins in
  `requirements.txt`) from their wheels on PyPI, downloading only the releases an advisory
  leaves out. Projects whose dependencies need system libraries to build (zulip and mealie in
  the benchmark, where `uv sync` failed on python-ldap) are now read too, and poetry and pip
  projects no longer need a `.venv`.

### Fixed
- `--range-check` no longer reports a record when another record of the same vulnerability
  covers the release, since scanners read both. On zulip it reported twisted 26.4.0 under
  PYSEC-2026-4304 (ends at 25.5.0), although GHSA-8pqf-f4m5-798g covers 26.4.0 and PyPI lists
  it for that release, so scanners that read PyPI's or GitHub's data report it.
- Without a `.venv` or a uv.lock, `--range-check` read the packages of the Python running
  depquiet, not the project's. It now reads the lockfile, or skips the Python part with a
  warning; a lockfile it cannot read, or one with no pinned release, is never a clean result.

## [0.78.0] - 2026-12-05

### Added
- `--range-check` names the release to move to for Python findings too: the lowest regular
  release above the installed one whose wheel on PyPI has the fix, bisecting up to the
  newest. Nothing is named when the newest wheel lacks the fix or cannot be read. Run for
  real on transformers 5.12.0 (GHSA-x9r9-c232-4q39), it names 5.17.0, where the fix shipped.
  On the benchmark projects (December 5, 2026): transformers 5.13.1 in paperless-ngx names
  5.17.0, and nltk 3.9.4 in posthog names 3.10.3, the release the study found has the fix.

### Changed
- The weekly advisory watch reads wheels with the same code as `--range-check`
  (`rangecheck.wheel_dist` and `fix_shipped`).

## [0.77.0] - 2026-12-05

### Added
- `--range-check` on Cargo.lock, go.mod, composer.lock and Gemfile.lock names the release to
  move to: the lowest regular release above the locked one whose files have the fix, found by
  bisecting the releases up to the newest. Never a pre-release (katello's main-line fix first
  shipped in 4.21.0.rc1). It ends the terminal line ("41.0.4 has the fix."), is `upgrade_to`
  in `--json` and SARIF, and has a column in the Job Summary. Python findings leave it empty
  for now.
- On the benchmark fixture (December 5, 2026), it names kyverno 1.17.2, katello 4.20.1 and
  wasmtime 41.0.4: the releases the proposed corrections give.

## [0.76.0] - 2026-12-05

### Added
- GitHub Action input `range-check`: runs `--range-check` in CI (installs uv when a Python
  project needs a temporary environment).
- `--range-check --sarif`: each finding is a code scanning result on the lockfile it was read
  from (`go.mod`, `Cargo.lock`...; a Python project's `uv.lock`, `poetry.lock` or
  requirements file), at the advisory's severity, with `range_check: true` and the evidence in
  its properties. Until now these findings only reached the terminal, so code scanning never
  showed the releases every scanner reports clean.
- `--range-check --summary`: a "Range check" table in the Job Summary.

### Fixed
- The built-in OSV scan stopped with "could not read Cargo.lock (list index out of range)" on
  any Cargo.lock written by cargo since Rust 1.53: those start with a bare `version = 3` (or 4)
  line, which the reader took for a package version. So Rust projects were never scanned
  unless osv-scanner was installed. Cargo.lock is now read with `tomllib`, packages only.
  Found by the new range-check job in the benchmark workflow, on its own fixture.

## [0.75.0] - 2026-12-05

### Added
- `--range-check` reads `Gemfile.lock`: each gem is compared with its fix commit at the
  release's tag on GitHub, with release days from rubygems.org. It reports katello 4.20.0:
  GHSA-fwj4-6wgp-mpxm has one range, before 4.19.1 (a backport), and 4.20.0 came out before
  the fix (correction proposed: github/advisory-database#12262).
- The range study and the weekly advisory watch cover RubyGems.

### Fixed
- Gemfile.lock scans queried OSV with the platform in the version (`1.16.2-x86_64-linux`), a
  version OSV does not know, so compiled gems such as nokogiri were never matched. The
  platform is now dropped. Gems from GIT and PATH sections, which are not on a gem server, are
  no longer queried.

## [0.74.1] - 2026-12-04

### Fixed
- Lockfile scans (via OSV.dev) showed the fix of an advisory's first range, whatever the
  installed release: kyverno 1.17.1 was told "update to 1.16.4", a lower release. The fix
  shown is now the one of the range that holds the installed release, else the lowest fixed
  release above it, and never one below it.

## [0.74.0] - 2026-12-04

### Added
- `--range-check --json`: each result keeps when the advisory was published and last modified
  (`advisory_published`, `advisory_modified`), as read at scan time. Advisory ranges get
  corrected (wasmtime's GHSA-243v-98vx-264h and pebble's GHSA-4685-2x5r-65pj were confirmed by
  their maintainers on December 4), and a newer `modified` tells a result is worth checking
  again. Suggested by Arun Rajkumar.

## [0.73.1] - 2026-12-04

### Fixed
- `--range-check` on Cargo.lock, go.mod and composer.lock: the merge-commit check ran git with
  a fixed Linux PATH, so on Windows it found no git and skipped every fix commit, reporting
  nothing. It now asks GitHub's API for the commit's parents first, then runs git with the
  system's PATH.

## [0.73.0] - 2026-12-04

### Added
- `--range-check` now reads `Cargo.lock`, `go.mod` and `composer.lock` too. For each pinned
  release an advisory's range leaves out, it compares the fix commit with the release's code:
  the published `.crate` (placed by `.cargo_vcs_info.json`), the Go module's tag, or the
  commit Packagist records. Stricter than the Python check: a fix commit in another repository
  or a merge commit is skipped, and a report needs the newest release to have the fix. Cases
  it reports: kyverno 1.17.1 (GHSA-f9g8-6ppc-pqq4 says fixed in 1.17.0; the fix shipped in
  1.17.2), wasmtime 41.0.3 (GHSA-243v-98vx-264h names 41.0.4 as patched but no range covers
  the 41 series), nornicdb 1.0.42 (`1.0.42-hotfix` sorts before 1.0.42 in semver).
- The range study covers crates.io, Go and Packagist: 13 more advisories confirmed by hand, 7
  rejected with the reason (`benchmarks/range_check/README.md`, "Beyond PyPI").
- The weekly `advisory watch` workflow checks new crates.io, Go and Packagist advisories as
  well as PyPI ones.

## [0.72.0] - 2026-12-03

### Added
- `--range-check` (Python): installed releases an advisory leaves out whose files still have
  the code its fix commit removes. Every scanner that reads the advisory reports them clean.
  Two cases are checked: an advisory with no patched release that ends below the installed
  release (GHSA-x9r9-c232-4q39 ends at transformers 5.8.1; 5.9.0 to 5.16.1 still have the
  vulnerable code, fixed in 5.17.0), and an advisory that names a patched release at or below
  the installed one, which came out before the advisory (GHSA-9r6g-266r-89x4 says nltk 3.9.4
  is patched; the fix shipped in 3.10.3). A release is reported only when its files have at
  least 80% of the lines the fix removes (3 or more) and at most 20% of those it adds.
  Reports only: no alert is filtered and the exit code does not change.
- `range-check benchmark` workflow: `--range-check` on eight uv projects. At pinned commits it
  found transformers 5.13.1 in paperless-ngx and nltk 3.9.4 in posthog, both checked by hand;
  zulip and mealie could not be synced and are reported as not run.

## [0.71.0] - 2026-12-02

### Changed
- The unused-cap note says the cap "is not there for its own code" and that the fix belongs
  upstream "in loosening or dropping it", no longer that the cap "guards nothing". pydrive2
  caps pyOpenSSL without importing it because oauth2client broke on pyOpenSSL 24.3.

### Fixed
- The unused-cap check reads the capped package's module names from its own wheel, so an
  import under another name (protobuf as `google.protobuf`) counts.
- It reads the wheel a Python 3 install picks, not a Python-2-only one first.
  cos-python-sdk-v5 1.9.46's Python 2 wheel caps certifi at 2021.10.8 and its Python 3 wheel
  does not. Verdicts cached by 0.70.x are not reused.

### Added
- `benchmarks/unused_caps/pypi_index.py`: the same question for PyPI's 15,000 most-downloaded
  packages. 37 base requirements in 32 packages keep every user on a release with a known
  advisory, of a package they never import; each checked by hand against the wheel.

## [0.70.2] - 2026-12-02

### Changed
- In a workspace, the project's own members that pull a package in are listed apart from its
  third-party parents. On langflow, "via cleanlab-tlm, langflow-base, lfx and 28 more" is now
  "via cleanlab-tlm (and 30 of the project's own packages)". The JSON report and the MCP tool
  name them in a new `own_parents` field, and `introduced_by` keeps the third-party ones.

## [0.70.1] - 2026-12-02

### Fixed
- In a workspace, a package that reaches the vulnerable one only through the project's own
  members no longer lists every file that imports those members. On langflow (`2a5a436`) each
  of the 66 actionable alerts listed 2,055 to 2,268 files, mostly langflow importing its own
  `lfx` and `langflow-base`, so pillow, semver and accelerate showed the same three files.
  Now: semver 2 files (the cleanlab components), accelerate 1, pillow 18, filelock 31,
  soupsieve 10; dnspython keeps 842, through fastapi, pydantic and langchain. The evidence
  names those members separately ("Pulled in through the project's own packages"). No
  verdict changes: 66 actionable and 17 deprioritized before and after.

## [0.70.0] - 2026-12-02

### Added
- A blocked fix whose blocker never imports the package it caps says so, and where the fix
  belongs. depquiet reads the wheel of the blocker's newest release from PyPI (read, never
  installed or run); when no file imports the package, the plan and the dashboard say the
  cap guards nothing and that dropping it upstream fixes it, and the JSON report lists the
  blocker in `unused_caps`. Real case: langflow stays on semver 2.13.0 (CVE-2026-140095)
  only because cleanlab-tlm 1.1.39 requires `semver<3.0.0`, and nothing in cleanlab-tlm
  imports semver ([cleanlab-tlm #137](https://github.com/cleanlab/cleanlab-tlm/pull/137)).
  An import or a string naming the module counts as use; the name anywhere else (a compiled
  module, a data file) means it cannot tell, and nothing is said.

## [0.69.0] - 2026-12-01

### Added
- A scan-wide line for locks forked by Python version: how many alerts are in copies only
  older Pythons install, and the `requires-python` that would drop them. In the terminal
  notices and the dashboard issue. On langflow (main at `2a5a436`): "68 of 83 alerts are in
  locked copies that only Python below 3.11 (65) or 3.11.5 (3) installs: requires-python
  >=3.11.5 would drop those copies". Each alert already said it; nothing added them up.

## [0.68.2] - 2026-12-01

### Fixed
- `--fix-evidence` said `not_loaded` for dnspython's record type modules
  (`dns.rdtypes.IN.WKS` in langflow's benchmark run). `dns.rdata.get_rdata_class()` builds the
  module name from the enum member names in `dns/rdatatype.py` (`WKS = 11`), not from a
  string, so a DNS answer with that record type loads it. Names a package assigns at module
  or class level now count with its strings, and every module of the package is matched, not
  only the loaded ones: `dns.rdtypes.IN.WKS` is "can load later", through
  `dns.rdata` (line 809).
- A fix that changes no file the installed version has is `not_loaded` when nothing the
  project loads touches the package, instead of "can't tell".

## [0.68.1] - 2026-12-01

### Fixed
- `--fix-evidence` said `not_loaded` for modules a computed import can load. In langflow's
  benchmark run, Pillow's format plugins (`DcxImagePlugin`, `EpsImagePlugin`, ...) came out
  "not loaded", but `Image.open()` imports them through `Image.init()`, from the names in
  `PIL/__init__.py`. Now:
  - a computed import in an ordinary function makes every module of its package that the
    package's code names "can load later"; only one inside `__getattr__` (PEP 562, urwid's
    lazy loaders) stays gated by the attribute name;
  - what a "can load later" module imports can load later too (Pillow's `PdfParser`, through
    `PdfImagePlugin`), with the chain in the line;
  - dict keys that are not attribute names no longer count as lazy-loader names.
- A `not_loaded` line says when the project's files mention the package: usually a tool run
  as a command (mlflow runs virtualenv), which imports do not cover.
- mitmproxy, same environment: 2 setuptools alerts move from not loaded to can load later,
  through mitmproxy's PyInstaller hook.

## [0.68.0] - 2026-12-01

### Changed
- `--fix-evidence` says more, from a benchmark on eight projects (mitmproxy, saleor, zulip,
  mlflow, paperless-ngx, mealie, langflow, posthog):
  - a package nothing your code loads is `not_loaded` whatever its fix changed (C code, shell
    scripts, a file your version does not have), instead of "can't tell";
  - a loaded compiled module (a C or Cython extension) is searched for the changed module's
    name instead of making the verdict "can't tell"; finding it makes it "can load later";
  - an entry point counts only when code that reads its group is loaded, and commands
    (`console_scripts`) never do: virtualenv's and setuptools' own plugins no longer made
    every alert of theirs "can load later";
  - a package missing from the environment says why it usually is: an extra or an optional
    group that `uv sync` leaves out.
- On mitmproxy (51 alerts, the environment of its refreshed lock): 3 imported, 12 loaded,
  1 can load later, 32 not loaded, 3 no fix commit; before, 13 can load later and 4 can't
  tell. Docs: a new limit, tools run as commands (tox, virtualenv) are not imports.

## [0.67.0] - 2026-12-01

### Added
- `--fix-evidence` works on a fresh clone: a uv project without a `.venv` gets a temporary
  environment synced from `uv.lock` (`uv sync --frozen --no-install-project`), removed
  afterwards; the project's folder is not touched. If the sync fails, the evidence says no
  environment was found instead of reading depquiet's own packages.
- The fix pull request description and the dashboard issue get an "Is the fixed code
  loaded?" table when `--fix-evidence` ran: open alerts only, the loaded ones first.

### Changed
- The Action no longer runs `uv sync` itself for `fix-evidence`; depquiet does it in a
  temporary folder.

## [0.66.0] - 2026-12-01

### Added
- `--fix-evidence` (Python): reads the files each advisory's fix commit changed (OSV.dev and
  GitHub, cached) and says whether the project's imports load them in its `.venv`: imported,
  loaded (with the import chain), can load later (an import inside a function, a lazy
  loader whose name is used, an entry point, a name in your settings), not loaded, or can't
  tell and why. Evidence only: no verdict changes. On the demo project, urwid's
  CVE-2026-103022 is fixed in `urwid/display/web.py`, which `import urwid` does not load.
  In the terminal, the JSON (`fix_evidence`), the Action (`fix-evidence: true`) and the MCP
  server (`triage_alerts(fix_evidence=true)`). Docs: docs/fix-evidence.md.

## [0.65.1] - 2026-11-28

### Fixed
- `--test` counted the lock that finds a newer release as a run of your command: the
  summary said 8 runs where the command ran 7 (the pull request on
  depquiet-green-pr-demo, opened with 0.65.0, says 8).
- `--fix --test` printed "Running: uv lock ..." for a plan it then did not apply because the
  command did not confirm it; it now prints "Then run:".
- A fix left out by `--test` now says when the newest release your requirements allow
  failed the command too ("4.0.13, the newest release your requirements allow, fails it
  too"), and the terminal and the pull request show the whole reason instead of cutting it
  at 200 and 300 characters.

## [0.65.0] - 2026-11-28

### Added
- `--test`: a fix that breaks your command gets one more try at the newest release your
  requirements allow. If that release passes and has no advisories of its own, the plan
  takes it and says why; otherwise the fix is left out as before. Real case
  (depquiet-green-pr-demo): urwid 4.0.7, the advisory's fix, breaks mypy, and 4.2.5,
  allowed by `urwid<5`, passes; the plan now fixes all three packages instead of two.

### Fixed
- A tested plan's pull request no longer ends with "depquiet checked that the versions
  resolve, not that your code works with them": it says which command passed.

## [0.64.1] - 2026-11-28

### Changed
- `depquiet init --github` runs mypy and pytest when the project has both set up
  (`mypy && pytest -x -q`), instead of pytest alone: on mitmproxy, urwid 4 broke mypy and
  left the tests passing.

## [0.64.0] - 2026-11-28

### Added
- `depquiet init --github` writes `.github/workflows/depquiet.yml`: every Monday, one fix
  pull request (uv, Poetry, npm) and the dashboard issue. On a uv project with pytest set up
  (a requirement plus a test folder or its configuration) it sets
  `fix-pr-test: "pytest -x -q"`, or `mypy` when only mypy is, so a fix that breaks the
  project stays out. It prints the repository setting the pull request needs.
- The MCP tool `plan_fixes` takes `test_command`: on a uv project, the agent gets a plan
  whose fixes pass the project's own check, and the failing output of any fix left out.

## [0.63.0] - 2026-11-28

### Added
- `--test COMMAND` (with `--fix-plan` or `--fix`, uv projects) runs your own command, such as
  `pytest -x` or `mypy`, on a copy of the project without the plan and with it. When the plan
  breaks it, a binary search finds the fix that does, leaves it out with the failing output,
  and keeps the rest, so `--fix` applies only what your command passes. A command that
  already fails, or a failure that does not come back, blames no fix and applies nothing.
  `--test-timeout` bounds each run. Real case: on mitmproxy the plan moved urwid to 4.0.7,
  and CI failed mypy (63 errors), the Windows tests and the standalone builds.
- The Action's `fix-pr-test` input does the same before the fix pull request is opened.

## [0.62.0] - 2026-11-28

### Changed
- A fix plan leaves out a fix whose release has no wheel for a main platform (Linux x86_64 or
  ARM64, macOS Intel or Apple silicon, Windows x64) that the locked release has one for, and
  says so: installing there would mean building it from source. Real case: on usestrix/strix
  the plan widened `cryptography<49` to take 50.0.0, which has arm64-only macOS wheels, and
  that would have broken the project's Intel macOS build; the cap's comment said why. The
  JSON report lists the platforms in `no_wheel_for`.
- Widening an inclusive cap moves it to the fix (`tornado<=6.5.10` → `<=6.6.1`) instead of
  the next major (`<7`): `<=` names the newest release the project tested, as in mitmproxy,
  which caps every dependency that way.

## [0.61.2] - 2026-11-27

### Changed
- The README says how depquiet follows `uv audit`: pipe its JSON report into
  `depquiet --stdin --fix-plan` for a fix plan checked with uv, and in a uv project without
  pip-audit, plain `depquiet` already audits `uv.lock` with `uv audit` on its own. Checked with
  uv 0.13.10.

## [0.61.1] - 2026-11-27

### Fixed
- The Action's fix pull request no longer force-pushes over a commit someone added to it (a test
  fix, say): when the branch's last commit is not depquiet's, the run leaves the branch and the
  pull request alone, and says so.
- The MCP tool `plan_fixes` says that resolving can run the build code of the project and its
  dependencies, so agents use it only on code the user trusts, and it is no longer marked
  read-only, which some clients take as leave to run it without asking.
- A fix held back by a package whose newest release caps it ends with that requirement
  (`semgrep 1.187.0 requires wcmatch~=8.3`), without uv's message cut to fit after it.
- `depquiet init` names a Poetry or uv project by its lock instead of "pip".

## [0.61.0] - 2026-11-27

### Changed
- A first scan groups ACTION alerts by package, with the highest fix: on depquiet-floor-test,
  71 alerts took 170 lines, pillow's 40 of them with two different fix versions. Alerts are
  listed one by one only when `--check-fixes` reports on each fix.
- After a scan with fixable alerts in a uv, Poetry or npm project, the report ends with the next
  step: `depquiet --fix-plan`, which checks one change for all of them and changes nothing
  (`depquiet --fix` applies it).
- `--help` matches what works: `--fix-plan` and `--apply` cover uv, Poetry and npm, and
  `--raise-python-floor` uv and Poetry. The note for other projects no longer says that npm uses
  `--fix`: npm has a verified `--fix-plan`.

### Fixed
- `--fix` applies the verified fix plan in uv, Poetry and npm projects (the same as
  `--fix-plan --apply`). It used to run one upgrade per alert: on depquiet-floor-test it moved
  semgrep, a direct dependency, from 1.187.0 back to 1.136.0 to fix mcp (which brought in a new
  protobuf alert), and moved soupsieve to 4.0.0 and then back to 3.0.2 while reporting the alert
  fixed in 4.0.0 as fixed. Now it is one version per package, checked together, never a direct
  dependency moved back; it says which alerts the plan leaves open, and its exit code counts
  only those. `--fix --dry-run` shows the plan.
- In other projects, `--fix` runs one upgrade per package, to the highest fix its alerts name,
  and reports what it upgraded instead of "Fixed N alerts".
- With `--apply` the plan says "Running:" instead of "Then run:", and the confirmation names
  only what changed ("uv.lock is updated" when no requirement file was edited).
- A `pyproject.toml` (or `uv.toml`) that is a link to a file outside the project no longer
  crashes `--fix-plan` with a traceback. depquiet verifies on a copy of the project, which cannot
  follow that link, so the plan says so and plans nothing. A link inside the project still works.
- An unexpected error prints one plain message, says it is a bug in depquiet and where to report
  it, and exits with code `3` (never `0`). `DEPQUIET_DEBUG=1` shows the traceback.

## [0.60.5] - 2026-11-27

### Fixed
- The plan no longer proposes a fix that carries advisories of its own. An advisory names the
  first release that fixes it, and that release can have advisories published later: on
  LightRAG, the plan moved virtualenv to 21.14.10 and langgraph-sdk to 0.4.4, and a scan of the
  new lock flagged both again (fixed in 21.14.13 and 0.4.6). Each fixed release's advisories are
  now read from PyPI, and the plan moves on to the release that fixes those too, verified with
  the rest. If that later release does not resolve, the advisory's own fix is kept. The plan says
  so: "21.14.10, the advisory's fix, has advisories of its own, fixed in 21.14.13".

## [0.60.4] - 2026-11-27

### Fixed
- A fix is reported as held back by another package, with no release of it allowing the fix,
  only when that package's newest release on PyPI still leaves the fix out. uv failing with the
  blocker loosened only says that no version of it fits with the rest of the project: in camel,
  depquiet said no version of crawl4ai allowed pillow 13.0.0, yet crawl4ai 0.9.6 requires only
  pillow>=10.4, and camel's own `psutil<6` and its `agentops<0.4` were what kept uv on crawl4ai
  0.6.3. Such a fix now says the newest release allows it and gives uv's explanation; when PyPI
  cannot be asked, nothing is claimed. A confirmed blocker names the requirement that caps the
  fix (`semgrep 1.187.0 requires mcp==1.29.0`).

## [0.60.3] - 2026-11-27

### Fixed
- OSV.dev fallback: an advisory whose only severity is a vector depquiet cannot score (CVSS v4)
  is kept with an unknown severity instead of ending the whole scan. Found by the Blocker Index
  study: textual's `poetry.lock` stopped at PYSEC-2026-4320, and every other alert went unreported.

## [0.60.2] - 2026-11-27

### Fixed
- A fix that a higher `requires-python` lets in no longer keeps the package a first attempt
  named as its blocker (`blocked_by`), so the dashboard does not say another package holds it
  back. Real case: crewAI, where filelock was reported as blocked by litellm and wcmatch by e2b,
  while raising `requires-python` to 3.11 lets both in.

## [0.60.1] - 2026-11-27

### Changed
- uv plans leave out a fix that only fits by moving one of the project's own dependencies
  back, and report it as held back by that dependency with the older release that would allow
  it, instead of putting it in the plan with a warning. Real case: on the depquiet-floor-test
  demo, fixing mcp moved semgrep, a direct dependency, from 1.187.0 back to 1.136.0 (and 16
  other packages); now pillow and soupsieve are fixed and mcp is reported as "fits only by
  moving semgrep back from 1.187.0 to 1.136.0". Moving transitive packages back, or giving
  only older Pythons an older copy in a forked lock, still only warns. JSON: `needs_older`.
- Dashboard: a package held back by another one says whether an older release of it allows
  the fix (your call) or none does (only a change upstream unblocks it).

## [0.60.0] - 2026-11-27

### Added
- Dashboard issue (`--dashboard FILE`, Action input `dashboard: "true"`): one issue,
  "depquiet: dependency alerts", that gives every vulnerable package a state and what to do
  about it: fixed in the fix pull request (with its link), held back by another package that
  no release of lets the fix in (grouped by that package: on wagtail, semgrep held back mcp,
  opentelemetry-api and wcmatch, 8 advisories, that nothing in wagtail can fix), needs a change
  in the project (with the verified `requires-python` or `[tool.uv] environments` option), no
  fixed version reported, or deprioritized, which it never dismisses. Updated on every run.
  Built from depquiet's own scan: a workflow's `GITHUB_TOKEN` gets 403 on the Dependabot alerts
  API, with or without `security-events`.
- Fix plans record the packages that hold a fix back when no release of them allows it
  (`blocked_by` in the JSON).
- npm: `fixAvailable: true` (npm audit fix fixes it within the declared ranges) is kept as
  `fix_in_range`, so it is not reported as "no fix". A fix through a parent that would move the
  parent back (npm audit offered wagtail draftail 1.1.0 with 2.0.1 installed) is shown as that,
  not offered.
- uv plans say which fixes Dependabot cannot open, and why: the release needs a newer Python
  than the oldest one `requires-python` allows, which is the Python Dependabot resolves for
  (it ignores `[tool.uv] environments`). The fix pull request gets a "Why Dependabot did not
  open this" section, the terminal a line, the JSON `dependabot_cannot`. Real run on the
  state depquiet-floor-test was in before its fix: "pillow 13.0.0 needs Python >=3.11,
  soupsieve 4.0.0 needs Python >=3.11.5". The Python each release needs comes from PyPI.

## [0.59.2] - 2026-11-27

### Changed
- README: a section near the top shows the pull request Dependabot would not open, on
  depquiet-floor-test (`requires-python = ">=3.10"` with `[tool.uv] environments`): Dependabot
  moved pillow to 12.3.0, still vulnerable, and opened nothing for soupsieve; the `fix-pr`
  Action moved both to fixed releases in `uv.lock` only, and the 64 open alerts went to 0.
  PyPI shows the same README.
- The Action's description, which the GitHub Marketplace shows, now says what it does when
  Dependabot cannot update.

## [0.59.1] - 2026-11-27

### Fixed
- The `[tool.uv] environments` suggestion now says that Dependabot does not read it: Dependabot
  still picks its Python from `requires-python`, so it will not open those updates itself and
  each later fix of that kind needs a manual `uv lock`. A stac-auth-proxy contributor showed it
  with the Dependabot CLI; docs/fix-plans.md has the table.
- When the plan is empty and a higher `requires-python` would help, the terminal no longer says
  "--raise-python-floor" twice: the Python floor section already says it.

### Changed
- The `[tool.uv] environments` suggestion adds that the `fix-pr` Action can do the relock
  Dependabot will not. Real run on depquiet-floor-test: 64 open Dependabot alerts, one pull
  request from the Action changing only `uv.lock`, all 64 marked fixed after the merge.

## [0.59.0] - 2026-11-25

### Added
- uv plans: when a higher `requires-python` would unblock fixes, the plan also tries
  `[tool.uv] environments = ["python_full_version >= 'X'"]` on the copy, with `requires-python`
  unchanged. If uv resolves the fixes that way and nothing moves back, the Python floor section
  shows the line to add: the lock (CI, development) gets the fixes and the library's users keep
  installing on older Pythons. That is how wagtail undid the downstream breakage a higher floor
  caused (`python_floor.lock_environment` in the JSON).

### Added
- Python floor: when a fix it would unblock reaches the project only through development
  dependencies, the plan says so, and that for a library a higher floor costs users on older
  Pythons an install to clear alerts in tools they never install. The nmdc-schema maintainer kept
  `requires-python` for exactly that reason (soupsieve came only through the dev group).

### Changed
- uv plans: when a fix is left out because the lock already holds the fixed release for newer
  Pythons, the reason now names the exact `requires-python` that would fix the older copy, read
  from the lock's resolution markers ("Only raising requires-python to >=3.11.5 fixes the older
  copy").

## [0.58.2] - 2026-11-25

### Fixed
- uv plans: when the lock already holds a fixed release for newer Pythons and an older copy
  below (prefect: soupsieve 4.1.3 on 3.11.5+, 2.10 below), the alerts on the older copy made the
  plan pin `soupsieve==4.0.0`. That moved the newer Pythons from 4.1.3 back to 4.0 and gave the
  older ones beautifulsoup4 4.6.3. The plan now leaves such a fix out and says that only a higher
  `requires-python` fixes the older copy.

## [0.58.1] - 2026-11-23

### Fixed
- uv plans: a partial fix, or a fix by Python range, could move the older Pythons to a release
  with advisories the locked release did not have, and the plan counted only the alerts it
  closes. On whisperX, filelock 3.19.1 (4 alerts) became 4.1.0 for Python 3.10, which has 17
  others. The plan now asks pip-audit for each new release's advisories and drops a fix that
  brings any new one. The forked-fixes study is corrected: 18 clean fixes in 17 projects, 116
  alerts closed on newer Pythons, not 32 fixes and 460.

## [0.58.0] - 2026-11-22

### Added
- uv plans: when a fix needs a newer Python than the project's floor, the plan first asks uv
  for the package by name (`uv lock --upgrade-package soupsieve`) and keeps the result when uv
  locks one release per Python range: the full fix on the Pythons that can install it, the
  newest release that installs on the older ones, `requires-python` unchanged. Before, the
  partial fix pinned the older release for every Python. The FinanceDatabase maintainer
  asked for exactly this split in review and merged it (JerBouma/FinanceDatabase#269).
- uv plans: when a pinned fix resolves only by moving another package back (on FinanceDatabase,
  `soupsieve==4.0.0` gave Python 3.11.0–3.11.4 yfinance 0.1.96 from 2022), the plan asks for
  the fix by name and keeps that instead when nothing moves back.

## [0.57.1] - 2026-11-21

### Added
- npm pull request descriptions (`--fix-plan-report`, the Action's `fix-pr`) say what npm
  audit offered instead ("npm audit fix --force would move @tailwindcss/typography back from
  0.5.19 to 0.5.4") and which parent held each package back. The first real fix pull request
  on an npm project (depquiet-npm-fixpr-test #1) showed only the override.

## [0.57.0] - 2026-11-21

### Added
- The Action's `fix-pr` works on npm projects: one pull request with the verified
  `package.json` change (requirements and scoped overrides) and `package-lock.json`. npm
  runs with `--package-lock-only --ignore-scripts`, so no install script runs in the job
  that holds the push token.

## [0.56.3] - 2026-11-21

### Changed
- npm plans no longer include a major upgrade of the project's own dependency. When every
  fixed release is on a newer major line, that copy is left, with the jump named
  ("electron 33.2.1, your own dependency (devDependencies: ^33.2.1): every fixed release is
  on a newer major line (42.11.16 and up)…"). 0.56.2 widened upscayl's electron from
  ^33.2.1 to ^42.11.16. The package's other copies are still fixed.

## [0.56.2] - 2026-11-21

### Fixed
- npm plans: advisories bounded by prereleases (`>=15.0.0-canary.0 <15.5.30`, seen for next,
  electron and semver) made every release look vulnerable, so the plan said "no published
  release … is outside the advisories" and flagged versions no advisory covers (semver
  6.3.2). Prerelease bounds are now read exactly for stable versions.
- npm plans: an existing override of the same package under the same parent is named
  ("your package.json already overrides qs under typed-rest-client to 6.15.3; 6.16.1 is the
  lowest fixed release: raise it there") instead of being rewritten or reported as "npm
  still locks".

## [0.56.1] - 2026-11-21

### Fixed
- npm plans, from the first runs on real projects (OpenHands, nodemon, mathjs, upscayl; npm
  9.2, 2026-11-21):
  - Copies bundled inside another package (`inBundle`, like the minimatch npm 11.10.1 ships)
    are named instead of reported as "npm still locks", and do not block the fix.
  - A copy that `npm update` left vulnerable although its parent's range admits the fix now
    gets an override inside that range.
  - No override across a major version: such a copy is left, with the parent to upgrade
    named, and the package's other copies are still fixed (shown as "it leaves …").
  - The version shown is what the vulnerable copies became: upscayl's yaml 1.10.2 read
    "→ 2.9.1" because an unrelated 2.x copy was in the lock.

## [0.56.0] - 2026-11-21

### Added
- **`--fix-plan` and `--apply` for npm projects** (`package.json` with a `package-lock.json`
  v2 or v3), verified with npm on a temporary copy (`npm update --package-lock-only
  --ignore-scripts`). Round 1 takes what npm can do within semver, including npm audit's own
  fix when it is a plain upgrade of a parent. Round 2 adds an `overrides` entry, scoped to
  the parent that pins a vulnerable copy, for what is still vulnerable, on the fixed
  package's own major line. The plan says when npm audit's only fix is semver-major, and
  when that fix is a downgrade (`npm audit fix --force` would move
  @tailwindcss/typography back from 0.5.19 to 0.5.4). On an own fixture, npm audit went from
  9 vulnerable packages to 0.

### Fixed
- The report grouped by package named the wrong package when npm audit's fix is a version of
  the parent: "postcss-selector-parser … FIX: update to 0.5.4" now reads "FIX: update
  @tailwindcss/typography to 0.5.4".

## [0.55.0] - 2026-11-21

### Fixed
- When no fix resolves, `--check-fixes` and `--fix-plan` check whether the project locks at
  all without upgrades. If it does not, they say so once ("uv cannot lock this project as it
  is, even without upgrades") instead of listing uv's error under every fix as if it were
  about that fix. Found on python-telegram-bot, whose own `all` extra does not resolve on
  its declared Pythons.

## [0.54.0] - 2026-11-21

### Added
- **The fix plan says when a fix fits only by splitting the lock.** uv can fit soupsieve 4.0 on
  `requires-python >=3.11` by giving Python 3.11.0-3.11.4 beautifulsoup4 4.6.3 (2018). The plan
  now finds the split point, checks that raising `requires-python` to it (`>=3.11.5`) keeps one
  beautifulsoup4, and says so; `--raise-python-floor` puts that edit in the plan. Found by
  checking the Python floor study with the resolver.

### Fixed
- A build failure names the package and its last error. uv's hint ("Build failures usually
  indicate a problem with the package or the build environment") named neither, and every fix
  in the plan repeated it. When the package is the project itself or a local path
  dependency, the message says uv needs it to read the project's metadata.

## [0.53.0] - 2026-11-20

### Added
- **Partial fixes on Poetry projects too.** Asked to update a held-back package, Poetry moves
  it to the newest release that installs on the current Python (soupsieve 2.8.3 → 2.10 on
  `>=3.10`); the plan keeps that as a partial fix when it closes at least one alert.

### Fixed
- Versions compare without trailing zeros (`2.10` equals `2.10.0`): Poetry locks soupsieve
  "2.10" while the advisory says "2.10.0", and the partial fix counted one alert too few.

## [0.52.0] - 2026-11-20

### Added
- **Partial fixes on the current Python.** When the full fix needs a newer Python and the
  floor is not raised, the uv plan adds the newest release that installs on the current
  `requires-python`, verified with uv alongside the rest, and says how many of the package's
  alerts it closes (`closes 5 of 8 alerts; the other 3 need Python >=3.11.5`). The pull
  request description lists only the advisories it closes. Found on a test repository where
  Dependabot reported "cannot update" for soupsieve while 2.10 installs on Python 3.10.

## [0.51.1] - 2026-11-20

### Changed
- **The README leads with the fix plan.** It opens with the problem (Dependabot cannot update
  to a non-vulnerable version) and a real before/after of `--fix-plan`, and is 264 lines
  instead of 1,779. Reference material moved verbatim to `docs/` (fix plans, triage, inputs,
  CLI, CI, SBOM and OpenVEX, configuration, templates, benchmarks).
- `depquiet init` links the generated config to `docs/configuration.md`.

## [0.51.0] - 2026-11-19

### Added
- **`--raise-python-floor` works on Poetry projects.** A fix that needs a newer Python was
  left out with "held below by another requirement", which hid the cause: `poetry update`
  on a transitive package resolves and keeps the old version. depquiet now requires the fix
  directly on a copy, reads the Python each release needs from Poetry's error
  (`soupsieve (4.1.1) requires Python >=3.11.5`), and verifies the raised `requires-python`
  with Poetry, as the uv plan does. Without the flag the plan reports the option; with it,
  the diff raises `requires-python`. A `python` constraint in `[tool.poetry.dependencies]`
  is reported, not rewritten.

### Changed
- **The README shows the MCP server in a real agent run**: a 20-second GIF of Claude Code
  planning the fixes for a public uv project, ending at the plan that raises
  `requires-python` to 3.11.5.

## [0.50.2] - 2026-11-19

### Fixed
- **The Python floor plan read uv's hint wrongly in two cases.** uv writes
  `soupsieve==4.0 only supports >=3.11.5` for soupsieve 4.0.0, and the check only matched
  the exact version string, so the 3.11.5 floor was lost: with another fix needing 3.11,
  `--raise-python-floor` raised `requires-python` to 3.11, which leaves soupsieve's alerts
  open. Versions now compare without trailing zeros, and a floor hint that names the
  package limiting a transitive fix counts as the floor that fix needs. Found while an
  agent ran `plan_fixes` on a real project.

### Changed
- **The MCP tools describe every parameter and result field.** Parameters carry
  descriptions in the input schema, results have an output schema (`structuredContent`),
  and the tool descriptions say when to use each tool, what it needs (network; the plan
  runs the resolver) and that neither edits the project.

## [0.50.1] - 2026-11-18

### Added
- **depquiet on the MCP Registry.** `server.json` describes the server for
  registry.modelcontextprotocol.io, run as `uvx --with 'mcp>=2.3,<3' --with pip-audit depquiet
  mcp`; the README carries the `mcp-name:` marker the registry checks, and the release
  workflow publishes the entry after PyPI (GitHub OIDC, `mcp-publisher` pinned by version and
  checksum). New `depquiet mcp` subcommand, the same server as `depquiet-mcp`.

## [0.50.0] - 2026-11-18

### Added
- **An MCP server for coding agents** (`depquiet-mcp`, `pip install 'depquiet[mcp]'`), with two
  read-only tools: `triage_alerts` (the scan, trimmed per alert) and `plan_fixes` (the
  verified fix plan with its diff, lock command and Python floor option). Neither edits the
  project; the agent applies the plan when the user agrees. Checked end to end with the
  official MCP client over stdio on a real uv project with pip-audit.

## [0.49.0] - 2026-11-18

### Added
- An alert whose vulnerable copy uv.lock holds only for older Pythons says so: "only
  installed on Python below 3.11.5; requires-python >=3.11.5 would drop this copy" (`--json`:
  `python_scope`). With `requires-python = ">=3.11"`, uv locks soupsieve 2.10 for
  3.11.0–3.11.4 because every patched soupsieve needs 3.11.5; seen in four public projects
  in November 2026. The verdict does not change: those installs are still exposed.

### Changed
- With `--fix-plan`, the text report groups the alerts by package (the shape of the plan),
  with one summary line for the fix checks instead of three or four lines per alert. A
  known-exploited (KEV) alert is named on its package's line. On a fresh 0.48.0 run with 21
  alerts, 20 of them tornado, the output went from 107 lines to 50, and the plan from line
  79 to line 22. Without `--fix-plan`, every alert is listed as before.
- The Action's name (its GitHub Marketplace title) is now "depquiet — Verified Dependency
  Fix Plans", in line with the README. The `uses: samuelrojas-dev/depquiet@v0` reference
  does not change.

### Fixed
- SARIF paths are relative to the repository root, as GitHub code scanning reads them.
  With `--path` (Action: `path:`) set to a subfolder, alerts pointed at `app.js` instead of
  `sub/folder/app.js`, so GitHub could not link them to the file. The manifest fallback now
  names the manifest the project has (`pyproject.toml` when there is no
  `requirements.txt`). Found on depquiet's own repository, where the Action's smoke test
  opened alerts on `app.js:1` for its test fixture.
- A plan with nothing in it now says that the files asked for were not written
  (`Nothing in the plan yet, so plan.diff and plan.md were not written.`) and, when raising
  requires-python would let fixes in, to run again with `--raise-python-floor`. Found
  following the README on a fresh install of 0.48.0: neither file appeared, and nothing said
  why.

## [0.48.0] - 2026-11-18

### Changed
- The README, the PyPI summary and the Action description now lead with the verified fix
  plan, with the triage second. "What it is not" and "Compared to" say that Dependabot's
  reachability analysis (October 2026 preview, JavaScript/TypeScript, GitHub Enterprise
  Cloud) checks call paths, a deeper verdict than depquiet's package-level one for those
  projects.

### Added
- **The fix plan checks whether raising `requires-python` unblocks the fixes that need a
  newer Python** (uv projects). It raises the floor on the temporary copy, asks uv again,
  and reports how many fixes and alerts that lets through and which Python versions it
  drops. `--raise-python-floor` (Action: `fix-pr-raise-python-floor`) puts the
  `requires-python` edit in the diff, `--apply` and the fix pull request; without it the
  plan only reports the option, because dropping a Python version is the maintainer's
  call. In `--json` as `fix_plan.python_floor`. When the floor the fixes ask for still
  leaves uv splitting the lock just above it, with older packages below the split, the plan
  moves to the exact floor: on a public uv SDK, `>=3.11` gave Python 3.11.0–3.11.4
  beautifulsoup4 4.6.3 (2018), and the plan proposes `>=3.11.5`, which keeps one
  beautifulsoup4 (confirmed on that project in a disposable VM). The split points come from
  the lock uv writes on a temporary copy; up to three are tried, lowest first. Seen on real
  projects where Dependabot fails repeatedly on pytest because the project still declares
  `>=3.9`.
- **`--fix-filtered`** (Action: `fix-pr-include-filtered`): `--check-fixes` and `--fix-plan`
  also cover filtered alerts (development-only, test-only, ...), which Dependabot keeps open
  until the package moves. Off by default. Works for uv and Poetry plans.
- **The fix plan names everything the verified lock moves**, not only the fixes: a parent
  that moves without a requirement change, added packages, and packages nothing requires any
  more. In the text output ("It also changes uv.lock"), the pull request description (`--fix-
  plan-report`, the Action's `fix-pr`) and `--json` (`lock_changes`), for uv and Poetry.
  Found on microbiomedata/nmdc-lakehouse: the plan said "setuptools 81.0.0 → 84.1.0" while
  the lock also moved oaklib 0.7.4 → 0.7.5 and dropped six packages.

### Fixed
- **The fix plan warns when the lock moves a package to an older version.** On a
  public uv SDK, the plan that keeps Python 3.9 showed `jupyterlab 4.5.7 → 2.3.2,`:
  uv's line was `v4.5.7 -> v2.3.2, v4.x` (one copy per Python version), depquiet kept only
  the first version, and nothing said 2.3.2 is a downgrade. Every final version is now
  shown, downgrades are marked ⚠ and listed first, and the text output and pull request
  description say to check them (and that raising requires-python may avoid them).
- A fix the plan could not ask for is counted when the verified lock moves its package past
  the fix anyway. On a public uv SDK the plan listed `jupyterlab → 4.5.11` as not
  included while the same lock moved jupyterlab 4.5.7 → 4.6.6. It now shows "moves past the
  fix with the rest of the plan", and the command stays the one that was verified. A fix
  retried with a raised Python floor that still fails gives that reason, not the old one.
- Found on the first real run of the Python floor plan, on a public uv SDK:
  - a fix that uv says "only supports >3.9.0" (cryptography, which excludes 3.9.0 itself)
    was not read as a Python floor and was left out, although the plan already raised the
    floor past it;
  - fixes left out for a reason that names `requires-python` (a fix that needs a newer
    version of another package, say) are now tried again once the floor is raised;
  - the pull request header said "requirements" when only `requires-python` changed, the
    text said "1 more fix" for the only fix and "Python 3.9 and 3.10 is".
- With `--fix-plan` and output saved to one file (`> out.txt 2>&1`), the plan printed above
  the scan report.
- In a lock forked by Python version (a package locked twice, such as pytest 8.4.2 for 3.9
  and 9.2.0 for 3.10+), the plan reported the newer copy as the installed version and missed
  uv's `Update x v1, v2 -> v2` lines in its list of lock changes. It now reads the lower copy
  (the one the alert is about) and those lines.
- `--fix-plan FILE` says so when it writes no file: a plan that only moves the lockfile has
  no requirement diff, and the file silently did not appear.
- A scanner error that ends in a Python traceback is reported by its last line
  (`requests.exceptions.ReadTimeout: ...`) instead of a slice of the traceback.
- `depquiet baseline create` says why when it accepts nothing: baseline v2 accepts npm
  component evidence only, so on a Python scan it suppressed no alert while reporting
  success. It now names the alternative (`depquiet --baseline <scan.json>`).
- The baseline note agrees in number ("1 known finding suppressed").

## [0.47.6] - 2026-11-17

### Fixed
- **Five built-in template names described the wrong vulnerability.** They show in
  `depquiet explain` and in `--json` (`template_id`). Checked against each advisory:
  `axios-ssrf-server-only` is now `axios-xsrf-token-leak` (CVE-2023-45857 leaks the XSRF
  token; it is not SSRF), `node-forge-timing-attack` is `node-forge-signature-verification`,
  `postcss-redos` is `postcss-redos-and-parsing` (CVE-2023-44270 is a parsing error, not
  ReDoS), `express-open-redirect-static` is `express-open-redirect`, and
  `webpack-dev-middleware-dev-only` is `webpack-dev-middleware-path-traversal` (the template
  never checks that the package is development-only). The other 15 match their advisories.
- The lodash template also requires `zipObjectDeep` to be absent: CVE-2020-8203 is in that
  function, which the template did not check. It is now `lodash-prototype-pollution`.
- The report header says what produced the alerts ("Python, via pip-audit" instead of "pip",
  which read as if the project used pip); one blank line before the KEV note; "nothing
  scanned" names the full path instead of ending in "..".

## [0.47.5] - 2026-11-17

### Fixed
- **A dependency group uv installs in production could be filtered as development-only.**
  Groups were classified by name alone. But `uv sync --frozen --no-dev`, the usual
  production install, leaves out only the group named `dev`: every other group in
  `tool.uv.default-groups` is installed. With `default-groups = "all"`, a `docs` group's
  packages shipped and depquiet filtered their alerts. A group in `default-groups` is now
  production, whatever its name, except `dev`.

### Documentation
- The README states the rule above, and that for Poetry depquiet assumes production installs
  with `poetry install --only main` (`--without dev` would still install a non-optional
  `docs` or `test` group).

## [0.47.4] - 2026-11-17

### Security
- **A crafted report could put a `javascript:` link in the HTML report.** A SARIF rule's
  `helpUri` (or any advisory URL from a report piped to `--stdin`) was written into the
  HTML report as a link: `javascript:alert(document.domain)` ran on click. A URL is now kept
  only when it is an `http(s)` address, so HTML, Markdown, SARIF and annotations never get
  another scheme. Markdown links escape parentheses so a URL cannot close the link early.

### Fixed
- **`--fix --dry-run` said "✅ Fixed 8 vulnerabilities" and exited 0.** On the demo project 5
  of those 8 upgrades cannot install (botocore 1.29.0 holds urllib3 below 1.27), and 10
  ACTION alerts were still open. A dry run now lists the upgrades it would try, says they
  were neither run nor checked against the resolver (`--check-fixes` checks them), and
  exits as the scan does.
- **`--license` read a License field that names no license as UNKNOWN.** python-dateutil
  publishes "Dual License" with Apache and BSD classifiers, and failed the license check.
  The OSI classifiers are used when the field names no license. When a package has several,
  they are combined with AND, so the most restrictive sets the risk: the first one used to
  win, and MIT listed before GPL-3.0 read as MIT.
- The HTML report's first column is "Advisory" (it held PYSEC and GHSA ids under "CVE") and
  shows the CVE when the scanner's id is another. "Fixed 1 vulnerabilities" reads "Fixed 1
  alert".

## [0.47.3] - 2026-11-17

### Fixed
- **`--sbom` listed only the packages with an alert.** The SBOM was documented as a full
  component inventory, but the lockfile's packages never reached it: the demo project's
  CycloneDX file had 2 of its 9 packages. It now lists every package in the project's
  lockfiles (or in the SBOM read with `--from-sbom`), and warns when it can only list the
  packages with an alert. CycloneDX JSON and XML validate against the official 1.5 schemas,
  and SPDX passes spdx-tools' full validation.
- **The README's Dependabot command failed with more than one page of alerts.**
  `gh api .../dependabot/alerts --paginate` prints each page as its own JSON array, and
  depquiet answered "invalid JSON on stdin". Back-to-back arrays and `--slurp` output are
  now read as one list.
- **`snyk test --all-projects --json` was read as Dependabot alerts**, because it is an
  array: the real alerts were lost and one empty alert was reported. Arrays are now read by
  what they contain, and an array that is neither is refused.
- **A SARIF file with only code findings was reported clean.** A result that names no
  package (CodeQL, Semgrep) is not a dependency alert, and depquiet dropped it silently:
  Semgrep's output gave "No vulnerabilities found", exit 0. depquiet now says how many it
  left out, and a file with only code findings is "nothing scanned" (exit 2). The README no
  longer lists CodeQL and Semgrep as supported inputs.
- Dependabot keeps the GHSA id, and Snyk every other CVE and its own id, as aliases, so
  EPSS, KEV, ignores and `explain` find them.

## [0.47.2] - 2026-11-17

### Fixed
- **A policy rule on severity could hide every alert of unknown severity.** pip-audit and
  uv audit report no severity; depquiet stores such an alert as `moderate` and marks the
  severity unknown. Policy rules ignored that mark, so `severity: moderate` with
  `action: filter` dismissed every pip-audit alert of a project, and the scan passed with
  exit 0. A `severity` condition now never matches an unknown severity.
- **Trivy, Grype, npm, pnpm, Snyk, Dependabot and SARIF reports with no severity** (absent,
  empty, or `UNKNOWN`) were read as a measured `moderate`. They are now unknown, as for
  pip-audit, so reports, `--fail-on`, SARIF levels and policies treat them as unknown. Grype's
  `Negligible` reads as info; a SARIF `security-severity` CVSS score in a result's properties
  reads as its score's level instead of `moderate`.
- `depquiet stats --from-json` counted unknown severities as moderate.
- Results within a verdict were sorted by the severity's name (critical, high, info, low,
  moderate), so `--json` listed low before moderate. They are sorted by level.
- `depquiet --help` lists `stats` and `init`; two warnings said "alert(s)" and
  "suppression(s)".

## [0.47.1] - 2026-11-17

### Fixed
- **`depquiet explain` says only what the scan established.** Found in an end-to-end check
  of 0.47.0 installed from PyPI:
  - An alert can be looked up by its CVE alias: `explain CVE-2024-35195` reported "CVE not
    found" for the alert pip-audit names `PYSEC-2026-1873`, although the help asks for a
    CVE id.
  - From a saved scan, an alert with no severity (pip-audit, uv audit) showed
    "Severity: MODERATE", the placeholder it is stored with. It shows "UNKNOWN".
  - From a saved scan, the alert's aliases were dropped, so explain said it had "no CVE id
    or alias" and found no EPSS score although the scan had both.
  - "CISA KEV: not listed" appeared for scans that never checked KEV. It now reads "not
    checked" and says why. `--json` records `kev_checked`; a live `explain` checks KEV
    when the project's config asks for it.

### Documentation
- The README's headline table is remeasured with 0.47.0 (2026-11-15, same commits, in a
  disposable VM). Given the same pip-audit report, 0.39.0 and 0.47.0 agree on every verdict
  in all 18 projects; the alert counts grew because advisories were published.

## [0.47.0] - 2026-11-15

### Fixed
- **Cut lists say what they leave out.** The fix pull request listed at most 6 advisories
  per package without saying so: on the demo project it showed 9 of the 10 alerts it fixes.
  It now adds "and N more". The same holds for the parents (`via`) and import sites in the
  text report and in `depquiet explain`, and text cut to fit ends with "…".
- **A failed EPSS lookup is reported.** When api.first.org could not be reached, or answered
  with something unreadable, the report silently had no EPSS scores. depquiet now warns how
  many CVEs went without one, like it already did for KEV and CVE lookups. An unreadable
  answer no longer stops the scan.
- **Escape sequences from scanner reports never reach the terminal.** A title with control
  characters (from any report piped to `--stdin`) could clear the screen or rewrite earlier
  lines. They are removed when an advisory is read.
- `is_direct` in `--json` comes from the dependency graph. pip-audit, uv audit, OSV, Grype
  and Dependabot cannot tell direct from transitive, so the field was a placeholder `true`,
  even next to `"dependency_type": "unknown"`. It is now `null` when no file says.
- `--apply` and `--fix-plan-report` without `--fix-plan`, and a `--path` that does not
  exist, are refused before the scan runs, with an error that says what is wrong.
- `--fix-plan` on a project with nothing to fix says so instead of "No fix could be
  planned", and on a project without `uv.lock` it names Poetry and, for npm, `--fix`.
- Notes about the scan (KEV, baseline, failed lookups) print after the report's header,
  not before it.
- Counts agree in number ("1 alert", "1 vulnerable package"), and a scanner error no
  longer runs into the next sentence.
- `--fix-plan --apply` says that its exit code reports the alerts found before the plan
  was applied. It stays 1 on purpose: the Action applies the plan on a separate branch,
  so the scanned branch still has those alerts.

### Changed
- The Action installs pip-audit 2.10.1, uv 0.13.8 and Poetry 2.5.1, pinned, instead of
  the latest release of each: its fix-pr job holds a token that can push. `--fix-plan
  --apply` was verified end to end with uv 0.13.8 and with Poetry 2.5.1.
- Python 3.14 is tested in CI and declared.

### Documentation
- The README described Dependabot's result as `update_not_possible`, an internal
  dependabot-core name that GitHub's documentation does not use. It now quotes the message
  GitHub documents: it "cannot update" the dependency "to a non-vulnerable version". The
  0.45.0 entry below used the same name.

## [0.46.0] - 2026-11-14

### Added
- **`--fix-plan`, `--apply` and `fix-pr` for Poetry projects**, verified with Poetry's
  resolver, for `[tool.poetry.dependencies]` and `[project]` requirements. Because
  `poetry update --lock` never fails when another package holds a fix back, depquiet reads
  the holders from `poetry.lock`, lets Poetry move them, and checks the resulting lock.
  Exact pins stay exact; `^`, `~` and ranges keep their style. Verified with Poetry 2.5.1
  and pip-audit on two projects where botocore holds urllib3 below its fix: 10 alerts
  → 0 (legacy table, exact pins) and 16 → 1 (PEP 621 ranges; the one left is a filtered
  dev-only alert). Dependabot cannot make this change in Python projects
  (dependabot-core#16337), and Renovate's maintainers say security fixes for transitive
  packages in `poetry.lock` are not supported (renovate discussion #28776).

## [0.45.2] - 2026-11-14

### Changed
- Releasing is one step: merging the release pull request. The release workflow tags the
  merged commit when `pyproject.toml` carries a version that has no tag yet (and
  `__init__.py` and the changelog agree), then runs the usual verification and publishes.
  A tag pushed by hand still works. CI now validates the workflow files with actionlint.

### Fixed
Found by running depquiet on a new npm project with a real `npm audit`: none of its 72
alerts carried a CVE id.
- **EPSS and KEV never applied to `npm audit` scans.** npm reports only GitHub advisory
  (GHSA) ids, and both are keyed by CVE id. depquiet now looks up each advisory's CVE on
  OSV.dev (in parallel, cached under `~/.cache/depquiet`; never with `--offline`). The
  README claimed EPSS worked for npm audit; it does now.
- **`--kev` reported "0 of 72 CVEs on the CISA KEV catalog" when it could check none of
  them.** Advisories with no CVE id are no longer counted as checked, and a warning says
  how many could not be checked. A failed CVE lookup is reported too.

## [0.45.1] - 2026-11-14

### Fixed
Found by using `fix-pr` as a new user, on a real repository and real uv:
- On a project without `uv.lock`, the Action's fix pull request step said "no fix that
  uv's resolver confirms", which reads as "nothing to fix". It now warns that `fix-pr`
  works on uv projects.
- The README's opening never mentioned `--fix-plan` or `fix-pr`; it does now. The
  `fix-pr` section says to set `fail-on-action: "false"` (otherwise the job fails after
  opening the pull request) and that a closed pull request is opened again on the next
  run. `depquiet --help` lists `--fix-plan --apply`.

## [0.45.0] - 2026-11-14

### Added
- **`fix-pr`: one pull request with every fix that installs.** `--fix-plan --apply`
  applies the verified plan to the project (requirement edits, then `uv lock`; if the lock
  fails, every file is put back). `--fix-plan-report FILE` writes the plan as a pull
  request description. The Action's `fix-pr` input does both on a schedule and opens or
  updates one pull request (`fix-pr-branch`, `fix-pr-token`, output `fix-pr-url`). It
  covers what Dependabot leaves as `update_not_possible` in Python projects: a parent
  that must move to fix a vulnerable transitive dependency (dependabot-core#16337).
  Verified with uv 0.11.32 on a project where botocore held urllib3 back: 10 alerts
  before, 0 after. uv projects only; never runs on pull request events.

### Fixed
- The README's headline table said it was measured with depquiet 0.40.0; the study that
  produced it records 0.39.0 (0.40.0 was only the version bumped in the same commit).

### Added
- `benchmarks/fixcheck_study/remeasure.sh`: re-measures the headline table with the latest
  release in a disposable VM. One pip-audit run per project, given to both 0.39.0 and the
  latest release, so differences come from depquiet and not from new advisories.

## [0.44.1] - 2026-11-13

### Fixed
Found by using depquiet as a first-time user: PyPI page, quick start in a clean
environment, the Action docs.
- README "Direct vs. transitive" still said an unused direct dependency, and a
  transitive one whose parents are unused, are **filtered**. Both have gone to review
  since 0.41; the section now says development-only paths are the only rule that filters.
- `depquiet explain` said an advisory's EPSS score was "not looked up" because it is
  reported by a PYSEC or GHSA id. Since 0.42 the lookup uses the CVE alias, so a missing
  score means the lookup was skipped or failed, and that is what it says now.
- `--check-fixes` on a project without `uv.lock` said "needs uv on PATH" when uv was
  missing too; it now says first that it works on projects with a `uv.lock`.
- The PyPI summary ("Tells you which CVEs actually matter") promised more than depquiet
  checks; it now matches the repository description.
- Nine README links to `docs/` and `benchmarks/` were relative and broken on PyPI; they
  point to GitHub now. The Action's outputs are documented, with an example.

### Fixed
- `SECURITY.md` said depquiet "never runs code from scanned projects", that its only
  network call was EPSS, and that 0.1.x was the supported version. None of that was true:
  some modes start pip-audit, uv or npm, which can run build code or install scripts, and
  KEV, OSV.dev and PyPI are also reached. It now lists, per mode, what runs and whether it
  can execute project code, what is sent where, which project files can dismiss alerts,
  and that only the latest release gets fixes.

## [0.44.0] - 2026-11-13

### Added
- **`--fix-plan` plans fixes hidden by your `exclude-newer` cooldown.** Instead of
  switching the cooldown off, it writes an `exclude-newer-package` cut-off for that
  package only, one second after the fix was published, verified with uv's resolver:
  the package moves to the fix and no further, and the rest of the project keeps the
  cooldown. Existing exemptions are kept; the entry goes to `pyproject.toml` or `uv.toml`,
  wherever `exclude-newer` is set. This is the narrow exemption uv's maintainers suggest
  instead of a blanket bypass (astral-sh/uv#18995). Verified end to end with uv 0.11.32.
- **Every scan warns about stale `exclude-newer-package` entries**: a per-package date
  older than the project's own cut-off holds that package on old releases (with a
  rolling `"7 days"` cooldown, uv moved requests back from 2.34.2 to 2.32.4 in a real
  run). With a rolling cooldown, `--fix-plan` prints the date after which to remove the
  entry it writes (`remove_after` in JSON). Package names with a dot are quoted and
  Windows line endings are kept when the entry is written.

## [0.43.0] - 2026-11-13

### Changed
Found by a black-box audit: dozens of small projects where the vulnerable package runs
in production, each checked for whether depquiet hides it. depquiet now filters on its
own only what development alone pulls in; everything else is kept and explained.
- **Test-only use no longer filters.** A production dependency imported only from tests
  was dismissed, though libraries load packages without any import naming them:
  Sequelize, TypeORM and Knex load `pg` from a dialect name, Next.js loads `sharp`,
  PyJWT loads `cryptography`. Adding a test made the alert disappear. It is now kept for
  review, with a note. On the benchmark, the realworld app's 33 axios and form-data
  alerts, imported only from its end-to-end tests, move from filtered to review.
- **Built-in community templates no longer dismiss on their own.** They match only when
  nothing imports the package, the case depquiet keeps for review because another
  library may load it: the `certifi` template hid CVE-2024-39689 in projects where
  `requests` uses certifi on every HTTPS call. A match now adds the template's note to
  the review. Custom templates without conditions still dismiss.

### Fixed
- A stale `package-lock.json` that still marked a package `"dev": true` filtered it even
  after `package.json` moved it to `dependencies` and the app imported it. The manifest
  now wins for the top-level copy; a nested copy under a dev tool keeps its own scope.
- Templates match an advisory's aliases, not only its id.
- `depquiet explain` showed a package imported only from tests as "reachable".
- README: the filter table said reachability filters transitive packages of unused
  dependencies; those have been kept for review since 0.41. The benchmark row for the
  2022 Express app showed its ACTION count (13) as filtered; it filters 8. Totals:
  111 of 535 alerts filtered (21%), not 149 (28%). The `depquiet stats` example is
  regenerated from that run. Added a note on devDependencies that a bundler ships.

### Security
- `action.yml` and the release workflow pin third-party actions to commit SHAs (the
  same commits their tags pointed to); Dependabot keeps them updated.

## [0.42.2] - 2026-11-12

### Fixed
Found by running 0.42.1 from PyPI on a real pip-audit project with live EPSS
scores (EPSS ordering and alias lookup worked as intended):
- Advisory titles were cut to 120 characters before Markdown was stripped, so
  a long link left titles like "urllib3's streaming API is". Titles are now
  cleaned first, then cut at a word, in every parser.
- EPSS scores below 0.5% showed as `EPSS 0%`, which reads as "no chance". They
  now show as `0.4%` or `<0.1%` in the terminal, Job Summary, HTML report and
  `depquiet explain`.
- `depquiet explain` called an EPSS score of 50%+ "escalated" and any other
  score "Above threshold", though EPSS no longer changes the verdict and no
  threshold is set by default. It now says the score orders the report.

## [0.42.1] - 2026-11-12

### Fixed
Found by reviewing 0.42.0 end to end, every command and input file:
- `depquiet init` wrote `epss_threshold: 0.1` into new configs, turning EPSS
  filtering back on. It now leaves it as a commented-out example.
- A missing, empty or wrong `--kev-file` crashed with a traceback and exit 1,
  the "findings" code; a CI step that tolerates findings passed without a KEV
  check. It is now an error with exit 2. A `{}` file no longer reads as "no
  exploited CVEs". When the KEV catalog cannot be downloaded, the warning goes
  to stderr, so `--json` users see it too.
- `--from-sbom` and `--stdin` input that cannot be read is exit 2 (was 1), and a
  JSON array given as an SBOM no longer crashes.
- A `--policy`, `--ignore` or `--config` file that yields nothing (wrong shape)
  was ignored silently; a lost policy can drop `flag` rules. It now warns.
- A fix that exists only as a pre-release (`26.10.0rc1`) is labeled
  `(pre-release)` in the terminal and in `depquiet explain`.
- `depquiet init --path` with a mistyped directory created that directory. It
  now stops with exit 2.

## [0.42.0] - 2026-11-12

### Changed
- **EPSS no longer filters or downgrades alerts by default.** EPSS is a
  probability over the whole internet, not a statement about your project, so
  a low score is no reason to hide an alert. It now orders the report: known
  exploited (KEV) first, then highest EPSS, then severity. To filter, pass
  `--epss-threshold`, set `epss_threshold` in `.depquiet.yaml`, or the Action's
  `epss-threshold` input (now empty by default). The old rule that turned an
  alert with EPSS below 30% into REVIEW is gone.
- EPSS lookups use the advisory's CVE alias. Before, pip-audit, uv audit and
  npm audit findings (named by PYSEC or GHSA ids) never got a score.

### Fixed
Found by installing 0.41.0 from PyPI in a clean environment and using it on uv,
requirements.txt and npm projects:
- `--check-fixes` showed only the last line of uv's error ("we can conclude that
  your project's requirements are unsatisfiable") with uv 0.11, which draws the
  cause tree with `╰─▶` instead of `cause:`. Both formats are read now.
- `depquiet explain` said "EPSS lookup was skipped or failed" for pip-audit and
  uv audit findings, whose ids are not CVEs. It now says EPSS scores CVE ids and
  names the advisory's CVE alias.
- Advisory titles in the terminal showed raw Markdown (`### Impact`, links) cut
  mid-word; they are one clean line now.
- `--fix` on a project without a uv.lock listed one line per advisory; it lists
  one line per package with the version that clears all of them.
- `--fix-plan` on a project without a uv.lock reported "--check-fixes works on
  projects with a uv.lock"; it names `--fix-plan`.
- The report footer said "product impact remains under investigation"; it now
  says what verdicts are based on. `depquiet --help` lists common runs and the
  `explain`, `diff` and `baseline` commands.

## [0.41.0] - 2026-11-12

### Added
- `--fix-plan [FILE]` (uv projects): the `pyproject.toml` changes that let the
  suggested fixes install together, verified with `uv lock --dry-run` on a
  temporary copy of the project, as a diff for `git apply` plus the `uv lock`
  command to run. It widens the project's own blocking requirements just enough,
  moves a pinned package that holds a fix back to a version uv picks (pinned in
  the project's style), and when not everything fits, keeps the largest set
  that resolves as a whole and reports the rest with uv's reason. Major version
  changes are flagged. Nothing in the project is changed. `--json` adds
  `fix_plan`.

## [0.40.6] - 2026-11-12

### Fixed
- A transitive package reached only through production dependencies the project
  declares but never imports was filtered as unreachable, while those direct
  dependencies themselves were (rightly) kept for review. Example: `uvicorn` in
  an extra, started from the command line, went to review, and `h11`, which
  parses every request it serves, was filtered. Such packages now go to review
  too, with a note. Dev-only packages are still filtered. The README benchmark
  and real-project numbers are unchanged by this.

## [0.40.5] - 2026-11-12

### Fixed
- Built-in template reasons made technical claims depquiet never verified, shown
  as the reason an alert was dismissed, and some were wrong: qs CVE-2022-24999
  "mitigated by default in Express 4.x" (Express 4.x was affected up to 4.17.2),
  the node-forge CVEs called a "timing attack" (they are signature verification
  flaws), lodash "only defaultsDeep and merge" (CVE-2020-8203 is zipObjectDeep).
  Each reason now states only what is checked: no import of the package, or of
  a direct dependency that brings it in. The matching was already conservative.
  A duplicate semver template was removed (20 built-in templates).
- Import detection for Rust, Ruby, Go, PHP, Java, C#, Swift and Dart treated
  comment markers inside strings as comments: `"assets/*"` opened a block
  comment that swallowed every later `use`/`require` up to the next `*/`, and
  `"issue #42"` cut the rest of a Ruby or PHP line. A missed import makes a
  used package look unreachable, so its alerts could be filtered. Comments are
  now removed by a scanner that keeps strings (and Rust raw strings and char
  literals); an unterminated string hides at most its own line. Rust (`use`
  inside functions) and Ruby (`require` anywhere) were the realistic cases.
- `always_flag` compared names exactly: `Django` or `PyYAML` in the config did
  not protect `django` or `pyyaml` from the scanner. Names now compare the way
  package managers do.

## [0.40.4] - 2026-11-12

### Fixed
- `--license` on a Python project listed the packages installed where depquiet
  runs, not the project's dependencies: on pallets/flask it reported 187
  packages (playwright, pytest, depquiet itself...), and a GPL dependency of the
  project that was not installed there was never seen, so the check could PASS.
  It now lists the project's locked packages (`uv.lock`, `poetry.lock`,
  `pdm.lock`, pinned requirements) and reads each license from the project's own
  virtualenv or PyPI for that exact version (78 packages on flask, matching its
  `uv.lock`). Unread licenses are UNKNOWN and fail; no lockfile is reported as
  not checked. PEP 639 `License-Expression` is read; `MIT-0` is known.
- The Action's PR comment step deleted any comment starting with
  "## 🔍 depquiet", whoever wrote it; it now deletes only the bot's own.

- An alert without a severity (pip-audit, uv audit) was shown and exported as
  `moderate`, a value no scanner reported: in the terminal, the Job Summary, the
  HTML report, `--json`, GitHub annotations, SARIF and the SBOM's CycloneDX
  ratings. It is now `unknown` everywhere. An ACTION alert without a severity is
  a SARIF `error` and an annotation `failure`, so code scanning merge protection
  set to errors no longer lets it through as a warning.

## [0.40.3] - 2026-11-12

### Fixed
- `.depquiet.yaml` slips weakened the scan in silence: a trailing comment turned
  `kev: true  # exploited` into KEV off and `always_flag: [lodash]  # core` into
  an unprotected lodash; `epss_threshold: 5` (meant as 5%) was accepted and
  filtered every alert with an EPSS score as low. Comments are now stripped, an
  EPSS threshold outside 0-1 is rejected (config: warning and 0.1; CLI: error),
  and unknown keys (`fail-on`) and unreadable booleans are reported.
- `--kev` never matched uv audit findings and rarely pip-audit ones: those name
  an advisory by its GHSA or PYSEC id and give the CVE as an alias, which was
  dropped, while the CISA KEV catalog lists CVE ids only. Aliases are now kept,
  KEV matches any of them, and `.depquiet-ignore` entries and policy `cves:`
  match them too. `--json` rows list `aliases`.

## [0.40.2] - 2026-11-12

### Fixed
- Policy rules could widen to every finding: a trailing `# comment`
  (`severity: [low, info]  # noise`), a misspelled key (`severty:`), an unknown
  severity, the documented `medium`, or an unreadable `epss_below` dropped that
  condition, so a filter rule meant for low-severity noise filtered critical
  alerts too. Comments are now stripped, `medium` means `moderate`, and a rule
  with an unknown key, severity or EPSS bound is skipped with a warning.
- `.depquiet-ignore`: an `expires` date with a trailing comment, slashes or a
  typo was read as no expiry, making a temporary suppression permanent. Comments
  are stripped, and an unreadable date now counts as expired, with a warning.
- `--fail-on high` (or `critical`) passed every pip-audit and uv audit alert:
  those scanners report no severity, and the placeholder `moderate` was compared
  as if measured. Alerts without a severity now count as meeting the threshold,
  with a note on stderr, and `--json` marks them `"severity_known": false`. The
  same placeholder from OSV.dev, SARIF and SBOM input is marked unknown too.

## [0.40.1] - 2026-11-12

### Fixed
- `--fix` on a Python project with a `uv.lock` updated nothing: a pip-audit alert
  ran `pip install` into the environment depquiet runs in, left `uv.lock` as it
  was, and was reported as fixed. It now runs `uv lock --upgrade-package`, and a
  refusal names what blocks the fix. Python projects without a `uv.lock` are
  never pip-installed: the requirement to raise is listed and the alert stays open.

## [0.40.0] - 2026-11-12

### Added
- Fix-check study rerun with per-alert checks: uv's resolver rejects the nearest
  fix for 502 of 991 kept alerts (51%); 58 of the 72 blocked package upgrades come
  down to the project's own pin. The study table counts fixes that resolve only
  with another package upgraded.
- GitHub Action input `check-fixes`: runs `--check-fixes` (installing uv if
  needed) and the Job Summary gains a "Can the fixes be installed?" table with the
  command for each upgrade that resolves and the next step for each that is blocked.

## [0.39.0] - 2026-11-11

### Added
- `--check-fixes` explains each blocked fix and what to do next: a pin in your own
  pyproject (named, with the requirement to widen), another package's pin (retried
  with that package upgraded in the same step, up to two rounds, printing the
  command that resolves), a Python floor, or an `exclude-newer` cooldown. The JSON
  `fix_check` gains `reason`, `next_step`, `also_upgrade` and `updates`.
- An alert whose package upgrade is blocked is checked against its own nearest fix,
  so an older backport that installs is reported as resolving.

### Fixed
- pip-audit and uv audit fixes: the fix version is the nearest one above the
  installed version, not the first listed (which could be an older release line).

### Documentation
- Fix-check study on 18 uv projects: uv's resolver rejects the upgrade that clears
  a package's alerts for 73 of 175 packages (42%), carrying up to 543 of 1,011 kept
  alerts with a fix. Script, raw results and VM runner in
  `benchmarks/fixcheck_study/`; numbers in the README.
- `--check-fixes` runs `uv lock`, which may execute build hooks (`setup.py`):
  documented in the README and the `--help` text, with the advice to use it only
  on trusted checkouts and not on pull requests from outside contributors.

## [0.38.0] - 2026-11-11

### Added
- `--check-fixes`: for a project with a `uv.lock`, asks uv's resolver
  (`uv lock --dry-run --upgrade-package pkg==version`) whether the fix of each
  alert still shown can be installed, and reports what blocks it if not. On
  saleor both surviving alerts are blocked: `oauthlib 4.0.1` is newer than the
  project's `exclude-newer-package` cut-off, and `opentelemetry-api 1.45.1`
  conflicts with the pinned `opentelemetry-semantic-conventions`. One
  resolution per package (the highest fix among its alerts); nothing is
  written. The result is shown under each alert and as `fix_check` in the
  JSON report.

## [0.37.0] - 2026-11-11

### Changed
- **A production dependency that the project declares but never imports is
  shown for review instead of being filtered as unreachable.** Measuring the
  filter on Python projects found it dismissing packages that are in use:
  pretix declares `oauthlib` and uses it through `oauth2_provider`, which
  imports it; open-webui declares `accelerate`, which `transformers` loads at
  runtime. A lockfile does not record either edge, and without one (pretix has
  none) no edge is known at all. The same applies to npm (an ORM loading its
  database driver by dialect name). Development dependencies and transitive
  packages are filtered as before. On the demo Express app 5 `lodash` alerts
  move from filtered to review; the five real projects in the benchmark are
  unchanged.

### Fixed
- Module names for `django-oauth-toolkit` (`oauth2_provider`), `django-allauth`,
  `django-storages`, `django-debug-toolbar`, `django-extensions`,
  `django-celery-beat`, `social-auth-app-django`, `social-auth-core` and
  `opentelemetry-api`, so their imports are recognised when the package is not
  installed where depquiet runs.

## [0.36.1] - 2026-11-11

### Fixed
- **GitHub Action:** it installed only depquiet, so a Python project had no
  pip-audit and fell back to OSV.dev, or failed with `offline: true`. It now
  installs pip-audit too (`install-pip-audit: false` to skip). It also
  installed the latest depquiet from PyPI whatever tag was used; it now
  installs the action's own code, so `@v0.36.1` runs 0.36.1 and a new tag
  works before PyPI's index lists it. CI now runs the Action on an npm and a
  Python project.
- **GitHub Action:** new `scanner` input, matching `--scanner`.
- The scan header read "(4 packages)" when 231 were audited: it counts packages
  with alerts, and now says "vulnerable packages".

## [0.36.0] - 2026-11-11

### Added
- `uv audit` (uv 0.13+) as an input and a scanner. Its JSON is accepted on
  `--stdin`, `--scanner uv` runs `uv audit --frozen`, and a uv project with uv
  installed and no pip-audit is audited with it instead of failing. pip-audit
  stays first when installed, so existing reports and finding ids do not
  change. Packages uv flags with an adverse status (archived, deprecated...)
  are named in the note. `fix` uses `uv lock --upgrade-package`.

## [0.35.0] - 2026-11-11

### Added
- A project with JavaScript (npm or pnpm) and Python dependencies is scanned for
  both in one run, each with its own scanner and triaged against its own graph.
  Until now a default run scanned the first ecosystem found and only named the
  other in a note. Each finding carries the package manager that reported it, in
  the JSON report and in `fix`, SARIF locations and annotations; finding
  identities match a single-ecosystem scan, so existing baselines keep working.
  If one scanner fails, the other's findings are kept and the note names the
  ecosystem that was not scanned. `--scanner` still limits a run to one.
- The license report covers every ecosystem of a merged scan.

## [0.34.0] - 2026-11-11

### Added
- Python projects that keep requirement files instead of a lockfile.
  `requirements*.txt` and the `requirements/*.txt` layout are audited (ansible/awx
  and apache/superset have nothing at the root and could not be scanned). Files
  named for tooling are left out unless they are the only ones. Compiled files
  are audited as written, with `--no-deps`, so no resolver runs and nothing can
  fail to install. The report names every file left out.
- When pip cannot resolve `requirements.txt` (home-assistant/core in a clean
  environment), the exact versions it lists are audited instead of the scan
  failing, and the report names the lines without an exact version.

### Fixed
- A dependency group named `pre-commit` was counted as production.

## [0.33.2] - 2026-11-11

### Fixed
- **False dismissal: every dependency group was treated as development-only.**
  PEP 735 and Poetry groups are named lists with no fixed meaning. zulip keeps
  its production dependencies in a group called `prod`, and all 43 of its
  `pip-audit` alerts were filtered, 17 of them for packages its servers run
  (`social-auth-core`, `pyasn1`, `tornado`...). On PostHog, 23 alerts for
  `transformers` and `torch` in a feature group were filtered the same way. A
  group is now development-only when its name says so (`dev`, `test`, `docs`,
  `lint`, `typing`, `ci`, `benchmark`...) and production otherwise, in
  `pyproject.toml`, in `uv.lock` and in Poetry groups. This affects every
  release that reads dependency groups, not only 0.33.

## [0.33.1] - 2026-11-11

### Fixed
- **False dismissal in uv workspaces (introduced in 0.33.0).** A member whose
  `pyproject.toml` declares `dynamic = ["dependencies"]` had an empty dependency
  list, so a package the root lists in a development group and a member ships as
  an extra was filtered as development-only (seen on pydantic-ai with `fastmcp`).
  Member dependencies are now read from `uv.lock`, the hatch
  `uv-dynamic-versioning` table or setuptools requirement files; without any of
  them the graph is incomplete and nothing is filtered.
- **Python scans were slow to unusable on large repositories (regression in
  0.33.0).** Every file was parsed again for every package and alert: more than
  eight minutes of triage on PrefectHQ/prefect for two alerts, now under ten
  seconds. Imports are indexed once per scan, for Python and for JavaScript,
  where a bounded cache had the same effect past 8,192 files.
- The scanned project's own `SyntaxWarning`s (invalid escape sequences) were
  printed on depquiet's stderr.
- Development groups were followed as dependencies of the project, so a plugin
  depending on the project appeared to pull in its linters and test tools, and
  those alerts were kept (12 of 17 on mlflow).
- `members = ["."]` and `./`-prefixed patterns in a workspace declaration marked
  the graph incomplete (langflow).

## [0.33.0] - 2026-11-10

### Added
- pnpm projects. `pnpm-lock.yaml` (lockfile v5 to v9, including the two-document
  layout of pnpm 10+) is read for the package list and the dependency graph, with
  each importer's `dependencies` and `devDependencies`. A project with that
  lockfile is audited with `pnpm audit` when pnpm is installed and through OSV.dev
  otherwise, and `pnpm audit --json | depquiet --stdin` is accepted. pnpm's
  per-finding `dev` flag filters an alert as development-only when every affected
  installed version carries it. `--scanner pnpm` selects it explicitly.
- Python usage evidence no longer lists files that only import a module sharing a
  name prefix with the package (`import django` for `django-auth-ldap`). The alert
  is still kept, and the report says the match is a name guess.
- npm alerts are filtered as development-only when every locked copy inside the
  advisory's range is marked `dev` in the lockfile, even if another copy of the
  same package is a production dependency at an unaffected version. Components
  carry the new `lock_scope` field.
- `--scanner npm|pip` chooses the scanner in a project with both ecosystems. The
  report now says which ecosystem a run did not scan instead of staying silent.

### Changed
- A report from `npm audit` or `pip-audit` is traced through that ecosystem's
  manifests and lockfiles only. A crate or Python package with the same name as
  an npm package no longer adds dependency paths to it.
- In workspaces, a member that uses a package without declaring it no longer
  blocks a development-only classification made by the members that declare it.

### Fixed
- Yarn Berry lockfiles (`version: 1.2.3`) yielded no packages, so a Yarn 2+
  project could not be scanned at all. Aliased entries are reported under the
  package they install, and workspace placeholders are skipped.
- A Yarn-only project no longer runs `npm audit` first just to fail on the
  missing `package-lock.json`.
- A lockfile that could not be parsed was skipped silently while the others were
  scanned. The scan now stops and names the file.
- A Python project that refers to itself in an extra (`all = ["myproject[a,b]"]`)
  was treated as one of its own dependencies. Every file imports the project, so
  every transitive package looked in use, and the project was shown as the path.
- When a Python package is installed where depquiet runs, its recorded module
  names are used on their own, without the name-based guesses.
- The dependency graph was marked incomplete, disabling every graph-based filter,
  by layouts that cannot hide a dependency path: several locked versions of one
  package in a shared lock, edges to uninstalled optional packages, two workspace
  members with the same name, a package name present in two ecosystems, and
  symbolic links to files that are not manifests or lockfiles. On Kong/insomnia,
  saleor and open-webui this kept every alert, including the ones
  `npm audit --omit=dev` drops. Links that stand in for a manifest, a lockfile or
  a directory still leave the graph incomplete.
- npm aliases (`"x-cjs": "npm:x@^4"`) are linked to the package they install, so
  an advisory for the real package is traced through dependents that list the alias.

## [0.32.0] - 2026-11-10

### Added
- Test-only usage filter (`test_only`): an alert is filtered when the package, and
  every used production dependency that pulls it in, is imported only from test
  code or test-runner configuration, is not run as a project command and is not
  named in any non-test file. Catches dependencies declared as production but used
  only by tests, which `npm audit --omit=dev` keeps. Requires complete graph and
  source coverage; otherwise the alert is retained.

### Fixed
- PEP 735 `{include-group = "..."}` entries in `[dependency-groups]` no longer mark
  the dependency graph incomplete. An include of a group that does not exist still
  does.

## [0.31.0] - 2026-11-10

### Added
- Offline reference-review workflow with pending forms, strict case/label/snapshot
  bindings, separate declared human/agent coverage, disagreement tracking and
  opt-in review-coverage gates. Human filter votes cannot weaken proposed labels;
  human retain/unknown constraints can make the safety gate stricter.
- Two additional pinned configuration contexts in a separate corpus extension,
  preserving the original ten labels/snapshots and frozen audits. Twelve pending
  forms and CI replay retain explicit zero-human-review provenance.
- Explicit npm/uv workspace discovery and independent dependency/source contexts,
  including deep declared members, per-workspace evidence and saved explanations.
- Bounded Python/JavaScript dynamic-loader observations with literal targets or
  explicit unresolved file/line evidence. Added graph and analysis coverage fields;
  legacy saved reports preserve unknown coverage when those fields are absent.
- Project-scoped baseline v2 creation (`depquiet baseline create`) with exact npm
  component contexts, reason/author metadata and a source-report SHA-256. Partial
  or unknown evidence remains unaccepted; every current context must be eligible
  and accepted before the finding's priority can be demoted.
- Instance-aware saved-scan diffs for matching explicit project IDs, including
  concrete versions/locations, unresolved context counts and a new-ACTION gate.
  Added `--project-id`, `--instances` and `--legacy-identities` for explicit scope
  binding and compatibility. Existing unscoped report identities remain supported.
- Auditable npm component candidates, separate from the advisory range: exact
  lockfile versions, node locations, SHA-256 provenance, stable instance IDs and
  per-advisory matched/not_matched/unknown associations. One lockfile snapshot is
  shared across an audit report; no package installation or Node runtime is needed.
- Explicit partial-resolution metadata and saved-scan explanations that preserve
  component evidence. Unsupported version/range semantics remain unknown.
- Structured dependency evidence and an ordered priority-decision history in scan
  JSON and saved-scan explanations. Preserve observations through policy, baseline,
  ignore and KEV decisions.
- A snapshot-bound reference evaluator with explicit coverage denominators and
  regression gates for unsafe or uncertain dismissals. Its initial two examples
  are labelled synthetic contract cases, not real-world accuracy measurements.
- Ten selected upstream advisory contexts across four pinned npm/Python projects,
  with frozen audit hashes, source evidence and explicit review provenance. Five
  require retention and five remain uncertain; human review is pending and no
  safe-dismissal or full-project accuracy claims are made.
- An offline upstream replay harness and CI matrix that check exact Git blobs and
  artifact hashes, keep missing selected findings visible to the evaluator and
  upload scan/evaluation evidence without running upstream code or installing it.

### Changed
- Automatic VEX assessments now remain `under_investigation`; CycloneDX analyses
  remain `in_triage`. Priority, EPSS and suppression rules no longer manufacture
  product-impact or mitigation claims. Existing triage gates are unchanged.
- VEX includes document version and assessment notes. CycloneDX retains all
  package/version references and priorities when one advisory affects multiple
  components. Incomplete scans cannot generate clean export artifacts.
- Reports distinguish no action-priority findings from a completed empty scan.
- CI evaluates controlled reference cases on every supported platform and runs
  for pull requests targeting development branches as well as main.

### Fixed
- Root development metadata no longer hides a production dependency in a deep
  declared workspace. Member sources/commands and shared-lock direct roots no
  longer bleed into sibling contexts; exported member edges exclude dev tools.
- Unreadable, malformed, missing or ambiguous graph/workspace inputs prevent
  dev-only and absence-based filtering. Recognized unresolved dynamic loaders
  block unreachable and conditional source-absence template decisions while
  preserving positive usage evidence. Cross-ecosystem name collisions and linked
  source boundaries retain explicit uncertainty.
- Legacy baselines with a declared project ID cannot suppress a different or
  unscoped project. Conflicting project IDs also fail in explicit legacy diffs.
- New npm versions or node locations no longer inherit an instance baseline's
  acceptance solely because their advisory/package is already known. Invalid
  instance inputs fail before priority changes or successful output artifacts.
- npm CycloneDX/SPDX/OpenVEX exports correlate advisories with concrete component
  instances, keeping versions outside the range in inventory without associating
  that advisory. Missing/partial resolution uses an explicitly unknown unversioned
  identity instead of manufacturing a component version from an advisory range.
- Exported PURL versions encode build metadata while preserving the standard's
  literal-colon rule. SPDX SECURITY references use the advisory reference type.
- Reachability and source-absence template conditions no longer dismiss findings
  based on included-source read/metadata errors or failed source-directory enumeration.
  Evidence retains observed imports and records coverage errors; unresolved usage
  stays unknown. Source content and read failures are shared within each scan.
- Saved-scan diffs preserve distinct advisory/package/version contexts instead
  of silently overwriting findings for another version. Adding a new affected
  version can trigger the new-ACTION gate even if that advisory was already present.
- Diffs reject explicit incomplete scans, malformed inputs and duplicate finding
  identities. Invalid-input errors return exit code 2 without a successful report
  or overwriting an existing summary; legacy reports without `scanned` remain supported.
- SBOM inventories now report an incomplete scan with exit code 2 when offline,
  empty, or unable to complete an OSV lookup, instead of claiming no vulnerabilities.
- OSV scans retrieve complete advisory records, including severity, CVE aliases and
  fixed versions, and handle paginated results without accepting partial reports.
- Keep explicitly imported transitive dependencies and packages shared between
  development and production dependency paths.
- Evaluate built-in template dismissal conditions conservatively and include all
  21 templates in installed wheels as package resources.
- Resolve scanner executables on Windows and audit every locked Python version,
  including multiple platform variants of the same package.
- Detect piped scanner JSON by its contents rather than the local project's ecosystem.
- Emit one JSON document with combined vulnerability and license results.
- Preserve operational failures in the GitHub Action, quote paths containing spaces,
  and generate diff summaries and comments from the original scan even after findings.
- Normalize SARIF paths on Windows and make unit tests independent of platform-specific
  permission APIs, default text encodings and installed vulnerability scanners.

### Changed
- CI tests Python 3.13 on Windows as well as the existing Linux matrix.

## [0.30.1] - 2026-11-04

### Fixed
- **A scanner that couldn't run looked like a clean project.** With pip-audit not
  installed, `depquiet` in a Python project printed "No vulnerabilities found"; so did a
  failed `npm audit` (no lockfile, network error), an OSV.dev network failure, and an
  empty or wrong directory. depquiet now falls back to OSV.dev lockfile scanning when the
  native scanner fails and says so, and otherwise reports "nothing scanned" with the reason
  and exits with code 2. It never reports an unscanned project as clean.
- pip-audit audited the environment depquiet ran in, not the project. It now audits the
  project's `uv.lock` / `poetry.lock` pins (without resolving or installing),
  `requirements.txt`, or `pyproject.toml`.
- Output crashed with `UnicodeEncodeError` on Windows when redirected
  (`depquiet > report.txt`, CI logs). Non-UTF-8 streams are switched to UTF-8.
- The README's GitHub Action example used `@v0`, a tag that didn't exist. Releases now
  move the `v0` tag to the latest version.

### Added
- OSV.dev lockfile scanning reads `uv.lock` and `poetry.lock`.
- Exit code `2`: nothing was scanned.
- Quick start section at the top of the README.

## [0.30.0] - 2026-11-04

### Fixed
- **Python dependencies were compared to imports by literal name.** `Django`, `PyYAML`,
  `Pillow` or `llama-index-core` never matched `import django`, `yaml`, `PIL` or
  `llama_index`, so real dependencies looked unused and their alerts were filtered. On
  mealie 0.27 filtered 200 of 229 alerts. Names are now mapped through the project's
  virtualenv metadata (`top_level.txt`/`RECORD`), a table of known mismatches, and rules
  (case, `python-` prefix, namespace prefixes, `django-` app labels).
- Dependencies used without an import were treated as unused: apps listed in
  `INSTALLED_APPS`, database drivers named in connection URLs, services started from
  scripts (`celery flower`), and plugins a library loads itself (FastAPI ->
  `python-multipart`, SQLAlchemy -> drivers). A dependency named in the project's code,
  scripts or config (not docs, manifests or lockfiles) now counts as used.
- pip-audit output that lists one advisory several times (same id, or a PYSEC id and its
  GHSA/CVE alias) produced duplicate alerts.
- Scans re-read and re-parsed every source file for every package checked. mealie (560
  Python files, 229 alerts) took 259 s; it now takes under 2 s.
- README links and the demo GIF are absolute, so they render on PyPI.

### Added
- `uv.lock` (direct, dev and transitive dependencies) and `poetry.lock` (transitive) in
  the dependency graph.
- Python benchmark scenarios: paperless-ngx (uv.lock) and mealie (poetry.lock) at pinned
  commits, audited with pip-audit. Across all six real projects: 535 alerts; 0.27 filtered
  419, depquiet now filters 102.

## [0.29.0] - 2026-11-04

### Fixed
- Dependencies the project runs instead of imports (`pm2 start` in `npm start`,
  `cross-env`, Procfile and Dockerfile commands) were treated as unused, so they and
  everything they pull in were filtered as unreachable. On
  hagopj13/node-express-boilerplate that was `pm2` and 45 alerts beneath it. A direct
  dependency now counts as used when one of its executables (lockfile `bin`, or the package
  name) appears in `package.json` scripts, a `Procfile` or a `Dockerfile`.

### Added
- Benchmark on three public Express projects pinned to a commit (hackathon-starter,
  node-express-realworld-example-app, node-express-boilerplate). Across them and the
  existing real scenario, `npm audit` reports 289 alerts; 0.27 filtered 202 and depquiet
  now filters 74, all with a traceable reason. Their source is cloned at the pinned commit
  at run time, not redistributed.

### Removed
- "You just saved ~N minutes of triage time" from the scan output. The number was
  filtered alerts × 2 minutes, an assumption presented as a measurement.

## [0.28.0] - 2026-11-04

### Fixed
- **Reachability no longer dismisses transitive dependencies.** Before, a package was
  "unreachable" whenever the app didn't import it directly, which is true of almost every
  transitive package. On a real Express app, 0.27 filtered 13 alerts in `body-parser`,
  `path-to-regexp`, `qs`, `cookie`, `send` and `serve-static`, all of which Express calls
  on every request. A transitive package is now filtered only when none of the direct
  dependencies that pull it in are imported, and a direct dependency also pulled in by an
  imported one stays reachable. Alerts whose dependency type can't be determined are no
  longer filtered on reachability.
- `depquiet fix` upgraded the wrong package for npm transitive advisories: it ran
  `npm install body-parser@4.22.3` when npm audit's fix was express 4.22.3. Fixes now target
  the package npm audit names (`fix_package`), and every output shows e.g.
  `express@4.22.3`.
- Filtered-reason breakdown printed `└─` before `├─` and didn't say that an alert can
  match several reasons.

### Added
- `depquiet.depgraph`: direct dependencies and dependency paths from `package.json`,
  `package-lock.json` (v1-v3), `yarn.lock` (v1, berry), `pyproject.toml` (PEP 621, PEP 735,
  Poetry), `Pipfile`, `requirements.in`, pip-compile `requirements.txt`, `Cargo.lock`,
  `Gemfile.lock`, `composer.json`/`composer.lock`, NuGet `packages.lock.json`,
  `pubspec.lock`, `go.mod` and `pom.xml`.
- Transitive packages pulled in only by devDependencies are filtered as dev-only.
- `dependency_type`, `introduced_by` and `fix_package` in `--json` output; `explain` shows
  which dependencies pull a package in; human output shows `via <parent>`.
- Real benchmark scenario (`benchmarks/fixtures/real-npm-express`) captured with npm itself
  by `benchmarks/capture_real.py`, with a per-alert verdict table in `RESULTS.md`.

### Changed
- README numbers now come only from the real benchmark. Removed the unsourced figures
  (89% noise reduction from synthetic fixtures, "3.5 hours per week", "60-80% unreachable",
  per-filter impact percentages, Snyk pricing) and the "zero false negatives" claim.

## [0.27.1] - 2026-11-04

### Fixed
- Release workflow now runs lint, format, mypy and the test suite, and checks that the
  tag matches `depquiet.__version__`, before publishing to PyPI. Previously any tag
  published without checks, including a tag pointing at an older commit.

### Note
- 0.19.0 through 0.27.0 were never tagged, so they were not published to PyPI. 0.27.1
  is the first PyPI release since 0.18.0 and includes every change listed below it.
- Release permissions (`contents: write`, `id-token: write`) are scoped to the publish
  job instead of the whole workflow.
- License scan no longer uses the deprecated `metadata["License"]` lookup, which will
  raise `KeyError` for packages without a License field on future Python versions.
- Formatting and mypy errors that kept CI red since v0.24.0.

### Added
- `.pre-commit-config.yaml` running ruff, ruff-format and mypy locally.
- `DeprecationWarning` is now an error in the test suite.

## [0.27.0] - 2026-11-04

### Added

- **`depquiet stats` aggregate statistics** — produces summary metrics from a scan or saved `--json` output for security dashboards and management reports
- Verdict breakdown with visual bar charts (ACTION / REVIEW / FILTERED)
- Severity distribution (critical / high / moderate / low / info)
- Filter reason breakdown (unreachable, dev dependency, low EPSS, template, ignored)
- Top affected packages ranking (`--top N` to control count)
- EPSS score distribution across severity buckets
- Fix availability summary (fixable vs. no fix)
- Human-readable and `--json` output formats
- 30 tests covering computation, formatting, JSON roundtrip, and CLI dispatch

## [0.26.0] - 2026-11-04

### Added

- **`depquiet explain` verdict explainer** — shows exactly why a CVE received its verdict, with every contributing signal laid out step-by-step
- Six signal types: EPSS score, reachability, dependency type, community template, CISA KEV, ignore rule
- Each signal shows its effect on the verdict: escalated (↑), filtered (↓), neutral (·), or not applicable (-)
- Two modes: live scan or from saved `--json` output (`--from-json FILE`)
- Human-readable output with verdict icons (🔴 ACTION / 🟡 REVIEW / 🟢 FILTERED)
- Machine-readable `--json` output for CI integration
- Fix availability and upgrade path shown when available
- 33 tests covering signal extraction, formatting, JSON output, lookup, and CLI dispatch

## [0.25.0] - 2026-11-04

### Added

- **`depquiet init` config scaffolder** — interactive subcommand that detects the project environment and generates a `.depquiet.yaml` with sensible defaults
- Auto-detects 11 package managers: npm, pip, Go, Cargo, Maven, Gradle, Gem, Composer, Pub, NuGet, and multi-manager monorepos
- Auto-detects 6 CI providers: GitHub Actions, GitLab CI, Jenkins, CircleCI, Bitbucket Pipelines, Azure DevOps
- Auto-detects existing scanners: Snyk, Trivy, Grype, OSV-Scanner, Dependabot, Renovate
- GitHub Actions projects get SARIF and summary outputs enabled by default
- `--yes` flag for non-interactive mode (CI/scripted setups)
- `--force` flag to overwrite existing config
- `-o` / `--output` flag for custom output path
- Generated config is loadable by depquiet's own config parser (round-trip tested)
- 48 tests covering detection, generation, overwrite protection, and CLI dispatch

## [0.24.0] - 2026-11-04

### Added

- **Expanded project configuration (`.depquiet.yaml`)** — every major CLI flag now has a config-file equivalent, enabling zero-flag CI runs from a single committed config file
- New config keys: `fail_on`, `kev`, `kev_file`, `license`, `policy`, `ignore`, `baseline`, `sarif`, `html`, `summary`, `sbom`, `sbom_format`, `vex`, `annotations`
- CLI flags always override config values when explicitly passed; config values serve as project defaults
- Output paths in config are resolved relative to the project root
- Enum validation for `fail_on` (critical/high/moderate/low/none) and `sbom_format` (json/xml/spdx) with warnings on invalid values
- Case-insensitive parsing for enum values and boolean yes/no/true/false
- 46 tests covering config defaults, key parsing, CLI-config merge semantics, validation, and edge cases

### Changed

- `Config.merge_cli()` now accepts all new keys with consistent override semantics: `None`/`False` means "not set on CLI, fall through to config"; explicit values win
- CLI internals refactored to detect which flags were explicitly passed (vs argparse defaults) so config values aren't silently overridden

## [0.23.0] - 2026-11-04

### Added

- **SBOM import — triage from third-party SBOMs** (`--from-sbom FILE` or `--stdin` auto-detection) — read CycloneDX 1.4/1.5 JSON or SPDX 2.3 JSON as input, extract vulnerabilities or package inventories, and feed them through the full triage engine
- New `parsers/sbom.py` module with `SbomParser`, `is_cyclonedx()`, `is_spdx()` detection, CycloneDX vulnerability + package extraction, SPDX SECURITY ref + package extraction, and purl parsing with ecosystem resolution
- **Two-mode operation**: if the SBOM contains vulnerability data (CycloneDX `vulnerabilities` array or SPDX SECURITY external refs), those are triaged directly; if not, the package inventory is extracted and queried against OSV.dev for known advisories
- Auto-detection in the engine dispatch chain — CycloneDX and SPDX SBOMs piped via `--stdin` are detected before scanner-specific formats
- New `--from-sbom` CLI flag for explicit SBOM file input (alternative to piping via `--stdin`)
- Purl parsing with support for scoped npm packages (`%40` → `@`), Go modules, Cargo, Maven, NuGet, Packagist, RubyGems, and Pub ecosystems
- CycloneDX severity mapping from both string labels and CVSS scores, fix version extraction from `affects.versions`, and component resolution via `bom-ref` lookup
- 53 tests covering purl parsing, format detection, CycloneDX/SPDX package and vulnerability extraction, severity mapping, engine integration, and the unified SbomParser API

## [0.22.0] - 2026-11-04

### Added

- **SPDX 2.3 SBOM generation (`--sbom-format spdx`)** — produce ISO/IEC 5962:2021-compliant Software Package Data Exchange documents, required alongside CycloneDX by US Executive Order 14028
- New `spdx.py` module with `generate_spdx_json()` and `write_spdx()` functions
- Auto-detection of `.spdx.json` and `.spdx` file extensions for format inference
- SPDX document includes: spdxVersion 2.3, CC0-1.0 data license, Package URLs (purl), SECURITY external references for known CVEs with depquiet verdict annotations, DESCRIBES relationships, and tool creator metadata
- Package inventory from lockfile parsing or fallback from triage results (same dual-source as CycloneDX)
- Deduplication of packages by purl (lockfile mode) or by name@version (scan-results mode)
- Integration with existing `write_sbom()` via `fmt="spdx"` — all three formats (json, xml, spdx) use the same CLI flag
- 22 tests covering SPDX ID generation, verdict annotations, document structure, lockfile/scan-result sources, deduplication, SECURITY refs, relationships, edge cases, file output, and integration with `write_sbom`

## [0.21.0] - 2026-11-03

### Added

- **OpenVEX document generation (`--vex FILE`)** — generate standards-compliant VEX (Vulnerability Exploitability eXchange) documents following the OpenVEX v0.2.0 specification
- Automatic verdict-to-VEX-status mapping: ACTION → affected, REVIEW → under_investigation, FILTERED → not_affected
- Machine-readable justifications for not_affected findings: `vulnerable_code_not_in_execute_path` (unreachable/dev), `inline_mitigations_already_exist` (low EPSS), `component_not_present` (community template), `vulnerability_not_exploitable` (ignored)
- Human-readable impact statements with EPSS scores and filter reason details
- Action statements for affected findings include fix versions, EPSS scores, and CISA KEV status
- Product and subcomponent identification using Package URL (purl) format
- `vex` input for the GitHub Action — generates and uploads the VEX document as a workflow artifact
- 57 tests for the VEX module covering status mapping, justifications, impact/action statements, JSON serialization, file output, and edge cases

## [0.20.0] - 2026-11-03

### Added

- **GitHub Check Run annotations (`annotations: true`)** — post inline vulnerability findings directly on PR diffs, like CodeQL or ESLint. Each ACTION or REVIEW finding becomes an annotation on the package manifest or reachable import file
- `--annotations FILE` CLI flag to write GitHub Check Run annotations JSON
- Severity-to-annotation-level mapping: critical/high → failure, moderate → warning, low/info → notice
- Automatic batching of annotations in groups of 50 (GitHub API limit)
- Annotations include CVE, severity, EPSS score, fix version, KEV status, and NVD link
- Support for 9 package manager manifest files (npm, pip, Go, Cargo, Maven, NuGet, Composer, Gem, Pub)
- `annotations` input for the GitHub Action — posts annotations via the Check Runs API using `GITHUB_TOKEN`
- 40 tests for the annotations module covering generation, content, paths, severity mapping, batching, serialization, file output, and KEV integration

## [0.19.0] - 2026-11-03

### Added

- **Standalone HTML report (`--html FILE`)** — generate a self-contained interactive HTML report with zero external dependencies. All CSS and JavaScript are inline for easy sharing via email, Slack, or artifact storage
- Severity donut chart using CSS `conic-gradient` — visual breakdown of critical, high, moderate, low, and info findings
- Collapsible sections: review auto-collapses when >5 findings, filtered always starts collapsed
- Dark mode support via `prefers-color-scheme` media query
- Client-side text search filtering across all findings tables
- Embedded JSON data blob for future client-side filtering extensibility
- XSS prevention: `html.escape()` for table content, Unicode escaping (`<`/`>`) for JSON in `<script>` tags
- `html` input for the GitHub Action
- 33 tests for the HTML report module covering structure, content, chart, collapsible sections, file output, CLI integration, JSON embedding, XSS prevention, and footer

## [0.18.0] - 2026-11-03

### Added

- **GitHub PR comment integration** — post scan diff results directly on pull requests with rich Markdown tables
- `depquiet diff --markdown` for GitHub-flavored Markdown output with severity badges, EPSS scores, and fix versions
- `depquiet diff --summary FILE` to write Markdown diff to a file (for `$GITHUB_STEP_SUMMARY`)
- `diff-base` input for the GitHub Action — provide a base scan JSON to enable automatic diff comparison
- `pr-comment` input for the GitHub Action — post scan diff as a PR comment (auto-updates on re-runs)
- `diff-new` and `diff-fixed` outputs from the GitHub Action for downstream workflow steps
- Severity badge mapping: 🔴 critical, 🟠 high, 🟡 moderate, 🔵 low, ⚪ info
- 10 new tests for Markdown formatting and CLI markdown/summary flags (44 total diff tests)

## [0.17.0] - 2026-11-03

### Added

- **Scan comparison (`depquiet diff`)** — compare two `depquiet --json` outputs to show new, fixed, and changed findings. Answers the PR-level question: "did this change introduce new vulnerabilities?"
- `depquiet diff base.json head.json` with human-readable output (emoji indicators, severity badges, EPSS scores)
- `depquiet diff --json` for machine-readable diff output
- `--fail-on-new` flag — exit 1 only when new ACTION findings appear (ideal for CI gates)
- `DiffFinding` and `ScanDiff` dataclasses for programmatic diff access
- 34 tests for the diff module covering dataclasses, scan comparison, formatting, JSON output, and CLI integration

## [0.16.0] - 2026-11-03

### Added

- **CISA KEV integration (`--kev`)** — check vulnerabilities against the CISA Known Exploited Vulnerabilities catalog. KEV-listed CVEs are auto-escalated to ACTION, reflecting BOD 22-01 requirements for federal agencies
- `--kev-file` flag for air-gapped environments — load a local KEV catalog JSON instead of fetching from CISA
- KEV data enrichment in JSON output (`kev.date_added`, `kev.due_date`, `kev.required_action`, `kev.ransomware_use`)
- KEV properties in SARIF output (`kev`, `kev_date_added`, `kev_due_date`, `kev_ransomware_use`)
- `kev` and `kev-file` inputs for the GitHub Action
- 24-hour local cache for the KEV feed with automatic fallback to expired cache on network failure
- Ransomware campaign usage tracking from KEV entries
- 27 tests for the KEV module covering parsing, catalog lookup, apply/escalation, file loading, caching, and CLI integration

## [0.15.0] - 2026-11-03

### Added

- **Baseline diffing (`--baseline`)** — only fail on NEW vulnerabilities not in a previous scan. Enables gradual adoption on existing codebases with tech debt
- `baseline` input for the GitHub Action
- Baseline identifies findings by `cve:package` key; known findings are demoted to FILTERED
- Works with `--fail-on` for layered control: baseline suppresses known, threshold gates new
- 16 tests for the baseline module covering load, apply, edge cases, and CLI integration

## [0.14.0] - 2026-11-03

### Added

- **Configurable CI gate (`--fail-on`)** — exit 1 only when ACTION items at or above a severity threshold exist. Options: `critical`, `high`, `moderate`, `low`, `none`
- `fail-on` input for the GitHub Action — overrides the boolean `fail-on-action` with severity-based control
- 15 tests for the fail-on module covering threshold logic, mixed severities, edge cases, and CLI integration

## [0.13.0] - 2026-11-03

### Added

- **GitHub Actions Job Summary** — rich Markdown report rendered directly in PR checks via `$GITHUB_STEP_SUMMARY`. Shows action items table with severity badges, EPSS scores, and fix versions; review items (auto-collapsed when >5); and filtered breakdown by reason
- `--summary` CLI flag to write GitHub-flavored Markdown summary to any file
- `ignore` input for the GitHub Action — pass a custom `.depquiet-ignore` path
- `license` input for the GitHub Action — run license compliance in CI
- `review` output from the GitHub Action — number of review-level items
- 18 tests for the summary module covering all verdict combinations, table rendering, severity badges, collapsing, and file output

## [0.12.0] - 2026-11-03

### Added

- **Suppression file (`.depquiet-ignore`)** — per-CVE and per-package suppressions with required reason, optional expiry dates, and author tracking for audit trails
- Match priority: CVE+package > CVE-only > package-only
- Expired entries print warnings instead of silently suppressing
- `--ignore` CLI flag for custom ignore file path
- Auto-detection of `.depquiet-ignore`, `.depquiet-ignore.yaml`, `.depquiet-ignore.yml` in the project root
- New `FilterReason.IGNORED` for suppressed items
- 45 tests for the ignore module covering parsing, matching, expiry, apply_ignores, and edge cases

## [0.11.0] - 2026-11-03

### Added

- **License compliance analysis (`--license`)** — scan all dependencies for license risk. Classifies ~60 SPDX license IDs into LOW / MEDIUM / HIGH / CRITICAL / UNKNOWN risk levels.
- Copyleft detection: flags GPL, AGPL, SSPL, BUSL and other restrictive licenses that may contaminate proprietary code
- SPDX expression support: `OR` picks the most permissive option, `AND` picks the most restrictive
- Common alias normalization: `"Apache License 2.0"` → `Apache-2.0`, `"GPLv3"` → `GPL-3.0`, etc.
- npm scanner: reads `license` / `licenses` fields from every `node_modules/*/package.json` (including scoped packages)
- pip scanner: uses `pip list` + `importlib.metadata` classifiers to resolve license IDs
- `--license --json` for machine-readable license output
- 33 tests for the license module covering classification, npm/pip scanning, report output, and edge cases

## [0.10.0] - 2026-11-03

### Added

- **Auto-remediation (`--fix`)** — automatically upgrade vulnerable packages with known fix versions. Runs `npm install pkg@ver` or `pip install pkg==ver` for ACTION items that have a `fix_version`.
- `--dry-run` flag — preview what `--fix` would do without changing `node_modules` or `site-packages`
- `FixResult` and `FixReport` dataclasses for programmatic fix tracking
- 17 tests for the fix module covering dry-run, success, failure, timeout, and edge cases

## [0.9.0] - 2026-11-03

### Added

- **Policy engine** — commit security policies alongside code (`.depquiet-policy.yaml`). Rules match on severity, EPSS, package, dev status, CVE IDs; first matching rule wins.
- `--policy` CLI flag and `policy` input for the GitHub Action
- Action aliases: `block` → ACTION, `dismiss`/`ignore`/`filtered` → FILTERED
- Custom lightweight YAML parser — no PyYAML dependency required

## [0.8.0] - 2026-11-03

### Added

- **CycloneDX 1.5 SBOM generation** — JSON and XML output formats compliant with OWASP CycloneDX 1.5 (EO 14028 ready)
- `--sbom` and `--sbom-format` CLI flags; format auto-detected from file extension
- `sbom`, `sbom-format` inputs for the GitHub Action; SBOM auto-uploaded as build artifact
- Package URL (purl) generation for 9 ecosystems: npm, PyPI, Go, crates.io, Maven, NuGet, Packagist, RubyGems, Pub

## [0.7.0] - 2026-11-03

### Added

- **SARIF v2.1.0 input parser** — pipe SARIF output from any scanner into depquiet via `--stdin`
- **Standalone lockfile scanning** via the OSV.dev API — no external scanner required; auto-detects lockfiles when no native scanner is found

## [0.6.0] - 2026-11-02

### Added

- **Reachability analysis for 10 languages**: Python (AST), JavaScript/TypeScript (AST), Go, Rust, Java/Kotlin, C#, PHP, Ruby, Swift, Dart/Flutter
- Each analyzer detects ecosystem-specific import patterns and build directory exclusions

## [0.5.0] - 2026-11-02

### Added

- **JavaScript/TypeScript AST-based reachability** — detects `require()`, `import` statements, and dynamic imports using `acorn`-style parsing
- **Go reachability analysis** — scans `.go` files for `import` blocks

## [0.4.0] - 2026-11-01

### Added

- **Snyk parser**: triage Snyk CLI output via `snyk test --json | depquiet --stdin` — auto-detects `vulnerabilities` array + `packageManager` key, extracts CVEs from `identifiers`, maps dependency chain depth from `from[]`, deduplicates CVE+package
- **AST-based Python reachability** (v2): upgraded from regex to `ast.parse()` — immune to false positives from comments, docstrings, strings, and variable names that tripped up the old regex. Falls back to regex for unparseable files (Python 2, encoding issues)
- **12 new community templates** (21 total): minimist prototype pollution, nth-check ReDoS, postcss ReDoS, glob-parent ReDoS, node-forge timing attack, shell-quote injection, qs prototype pollution, semver ReDoS, word-wrap ReDoS, tough-cookie prototype pollution, js-yaml code execution, certifi root CA removal

### Changed

- Test suite expanded from 234 to 292 tests
- Coverage maintained at **100%** across all 20 source files (948/948 statements)
- 6 parsers now supported: npm, pip, trivy, dependabot, grype, snyk

## [0.3.0] - 2026-11-01

### Added

- **Grype parser**: triage Anchore Grype output via `grype dir:. -o json | depquiet --stdin` — auto-detects `matches` array, deduplicates CVE+package, maps artifact types to depquiet ecosystems, handles both modern and legacy fix formats
- **Dependabot parser**: triage GitHub Dependabot alerts via `gh api /repos/OWNER/REPO/dependabot/alerts --paginate | depquiet --stdin` — auto-detects JSON arrays, processes only open alerts, deduplicates CVE+package, handles GHSA-only advisories
- **Dependabot example** in `examples/dependabot-alerts/` with sample alerts and expected verdicts
- **Benchmark suite**: reproducible filter-rate measurement across 4 scenarios — **89% noise reduction** proven across npm, pip, trivy, and grype

### Changed

- **Python reachability analysis**: upgraded from bare string matching to proper `import X` / `from X import Y` / `__import__('X')` detection — prevents false positives from package names appearing in comments or prose
- **Mixed-project reachability**: `check()` now searches both JS and Python files instead of picking one ecosystem, so mixed-language projects triage correctly
- trivy.py test coverage raised from 84% to 100%
- Test suite expanded from 156 to 234 tests
- Coverage maintained at **100%** across all 19 source files (869/869 statements)

## [0.2.0] - 2026-11-01

### Added

- **Trivy parser**: auto-detects `trivy fs --format json` output via `--stdin`, processes `lang-pkgs` results (skips OS packages)
- **`.depquiet.yaml` config file**: commit triage preferences alongside code — `epss_threshold`, `template_dirs`, `always_flag`, `offline`
- **`--config` CLI flag**: specify a custom config file path instead of the default `.depquiet.yaml` in the project root
- **`always_flag`**: packages that must never be filtered — forced to ACTION verdict regardless of filters
- **7 new community templates**: express open redirect, axios SSRF, webpack-dev-middleware, json5 prototype pollution, ip SSRF, requests proxy-auth leak, cryptography null dereference (9 total)
- **Trivy container example** in `examples/trivy-container/`
- **Node.js API example** with `.depquiet.yaml` config in `examples/node-api/`
- **Python web app example** in `examples/python-web/`
- PEP 561 `py.typed` marker for typed package compliance

### Changed

- Full `mypy --strict` compliance across all source files
- All bare `dict` annotations replaced with `dict[str, Any]`
- Parser list uses `Protocol` for structural typing
- Test suite expanded from 29 to 156 tests
- Coverage raised from 84% to 99%

### Fixed

- SARIF output bug: `_build_locations` crashed on missing imports field
- `_parse_yaml_simple` return type narrowed from `dict` to `dict[str, object]` for mypy strict

## [0.1.0] - 2026-10-31

### Added

- Core triage engine with four filters: devDependency, reachability, EPSS, and community templates
- npm audit JSON parser with full advisory support
- pip-audit JSON parser (stub, expandable)
- EPSS score integration via FIRST.org API (`--offline` to skip)
- Import reachability analysis for JavaScript/TypeScript projects
- Community template system with YAML-based dismiss rules
- Bundled templates: lodash prototype pollution, semver ReDoS
- SARIF v2.1.0 output for GitHub Code Scanning integration
- JSON output mode for programmatic consumption
- Colored terminal output with before/after noise reduction display
- CLI with `--sarif`, `--json`, `--offline`, `--stdin`, `--epss-threshold`, `--templates`
- CI exit code: 1 if ACTION items found, 0 otherwise
- Full test suite with 29 tests
- CI workflow with lint, typecheck, test matrix (3.11/3.12/3.13), and build
- Automated release workflow with trusted PyPI publishing

[Unreleased]: https://github.com/samuelrojas-dev/depquiet/compare/v0.82.3...HEAD
[0.82.3]: https://github.com/samuelrojas-dev/depquiet/compare/v0.82.2...v0.82.3
[0.82.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.82.1...v0.82.2
[0.82.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.82.0...v0.82.1
[0.82.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.81.0...v0.82.0
[0.81.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.80.0...v0.81.0
[0.80.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.79.0...v0.80.0
[0.79.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.78.0...v0.79.0
[0.78.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.77.0...v0.78.0
[0.77.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.76.0...v0.77.0
[0.76.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.75.0...v0.76.0
[0.75.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.74.1...v0.75.0
[0.74.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.74.0...v0.74.1
[0.74.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.73.1...v0.74.0
[0.73.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.73.0...v0.73.1
[0.73.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.72.0...v0.73.0
[0.72.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.71.0...v0.72.0
[0.71.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.70.2...v0.71.0
[0.70.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.70.1...v0.70.2
[0.70.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.70.0...v0.70.1
[0.70.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.69.0...v0.70.0
[0.69.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.68.2...v0.69.0
[0.68.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.68.1...v0.68.2
[0.68.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.68.0...v0.68.1
[0.68.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.67.0...v0.68.0
[0.67.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.66.0...v0.67.0
[0.66.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.65.1...v0.66.0
[0.65.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.65.0...v0.65.1
[0.65.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.64.1...v0.65.0
[0.64.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.64.0...v0.64.1
[0.64.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.63.0...v0.64.0
[0.63.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.62.0...v0.63.0
[0.62.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.61.2...v0.62.0
[0.61.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.61.1...v0.61.2
[0.61.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.61.0...v0.61.1
[0.61.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.60.5...v0.61.0
[0.60.5]: https://github.com/samuelrojas-dev/depquiet/compare/v0.60.4...v0.60.5
[0.60.4]: https://github.com/samuelrojas-dev/depquiet/compare/v0.60.3...v0.60.4
[0.60.3]: https://github.com/samuelrojas-dev/depquiet/compare/v0.60.2...v0.60.3
[0.60.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.60.1...v0.60.2
[0.60.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.60.0...v0.60.1
[0.60.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.59.2...v0.60.0
[0.59.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.59.1...v0.59.2
[0.59.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.59.0...v0.59.1
[0.59.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.58.2...v0.59.0
[0.58.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.58.1...v0.58.2
[0.58.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.58.0...v0.58.1
[0.58.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.57.1...v0.58.0
[0.57.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.57.0...v0.57.1
[0.57.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.56.3...v0.57.0
[0.56.3]: https://github.com/samuelrojas-dev/depquiet/compare/v0.56.2...v0.56.3
[0.56.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.56.1...v0.56.2
[0.56.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.56.0...v0.56.1
[0.56.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.55.0...v0.56.0
[0.55.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.54.0...v0.55.0
[0.54.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.53.0...v0.54.0
[0.53.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.52.0...v0.53.0
[0.52.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.51.1...v0.52.0
[0.51.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.51.0...v0.51.1
[0.51.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.50.2...v0.51.0
[0.50.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.50.1...v0.50.2
[0.50.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.50.0...v0.50.1
[0.50.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.49.0...v0.50.0
[0.49.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.48.0...v0.49.0
[0.48.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.47.6...v0.48.0
[0.47.6]: https://github.com/samuelrojas-dev/depquiet/compare/v0.47.5...v0.47.6
[0.47.5]: https://github.com/samuelrojas-dev/depquiet/compare/v0.47.4...v0.47.5
[0.47.4]: https://github.com/samuelrojas-dev/depquiet/compare/v0.47.3...v0.47.4
[0.47.3]: https://github.com/samuelrojas-dev/depquiet/compare/v0.47.2...v0.47.3
[0.47.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.47.1...v0.47.2
[0.47.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.47.0...v0.47.1
[0.47.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.46.0...v0.47.0
[0.46.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.45.2...v0.46.0
[0.45.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.45.1...v0.45.2
[0.45.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.45.0...v0.45.1
[0.45.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.44.1...v0.45.0
[0.44.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.44.0...v0.44.1
[0.44.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.43.0...v0.44.0
[0.43.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.42.2...v0.43.0
[0.42.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.42.1...v0.42.2
[0.42.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.42.0...v0.42.1
[0.42.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.41.0...v0.42.0
[0.41.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.40.6...v0.41.0
[0.40.6]: https://github.com/samuelrojas-dev/depquiet/compare/v0.40.5...v0.40.6
[0.40.5]: https://github.com/samuelrojas-dev/depquiet/compare/v0.40.4...v0.40.5
[0.40.4]: https://github.com/samuelrojas-dev/depquiet/compare/v0.40.3...v0.40.4
[0.40.3]: https://github.com/samuelrojas-dev/depquiet/compare/v0.40.2...v0.40.3
[0.40.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.40.1...v0.40.2
[0.40.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.40.0...v0.40.1
[0.40.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.39.0...v0.40.0
[0.39.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.38.0...v0.39.0
[0.38.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.37.0...v0.38.0
[0.37.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.36.1...v0.37.0
[0.36.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.36.0...v0.36.1
[0.36.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.35.0...v0.36.0
[0.35.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.34.0...v0.35.0
[0.34.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.33.2...v0.34.0
[0.33.2]: https://github.com/samuelrojas-dev/depquiet/compare/v0.33.1...v0.33.2
[0.33.1]: https://github.com/samuelrojas-dev/depquiet/compare/v0.33.0...v0.33.1
[0.33.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.32.0...v0.33.0
[0.31.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.30.1...v0.31.0
[0.21.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.20.0...v0.21.0
[0.32.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.31.0...v0.32.0
[0.20.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/samuelrojas-dev/depquiet/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/samuelrojas-dev/depquiet/releases/tag/v0.1.0
