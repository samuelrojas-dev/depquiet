# Online services that shut down

A company closes one of its APIs on a date, and from that day on every call to it fails. Your lock
file does not know: the package that makes the call is still there, installs well and has no
advisory. Several go around the new year:

| Day | What stops | What it is for |
|---|---|---|
| 31 December 2026, its last day | Google's [Perspective API](https://perspectiveapi.com/) | saying whether a comment is an insult |
| 1 January 2027 | Google's [Custom Search JSON API](https://developers.google.com/custom-search/v1/overview) | searching the web from a program or an AI agent |
| 11 January 2027 | [Firebase Dynamic Links](https://firebase.google.com/support/dynamic-links-faq) | links that open an app, `page.link`. In phone apps with an old Firebase Auth, also signing in with a link that comes by email |
| 14 January 2027 | OpenAI's `gpt-4o`, `gpt-4o-mini`, `gpt-4.1` and `gpt-4.1-mini` | those are models: [`depquiet models`](models.md) |

`depquiet services` looks in your files, and in the npm and Python packages you installed, for the
services that it knows.

```bash
uvx depquiet services
```

In a small project with a search, a bot and `langchain-community`:

```
Your code calls online services that shut down:
  Custom Search JSON API (Google), goes on 1 January 2027, in 3 days
      app.py:10
      https://developers.google.com/custom-search/v1/overview
  Assistants API (OpenAI), off since 26 August 2026
      app.py:6
      Instead: the Responses API.
      https://developers.openai.com/api/docs/deprecations

Packages that have code for one. It matters if you use that part of them:
  langchain-community 0.4.2  Custom Search JSON API (Google), goes on 1 January 2027, in 3 days
      langchain_community/utilities/google_search.py:97
      Your code uses it: app.py:3 imports GoogleSearchAPIWrapper
```

It reads files. It runs nothing, installs nothing and sends nothing. It never prints a line of your
code, because a key or the address of a webhook can be on it: only the place.

## What to do with each one

- **Look at what your program does when the call fails.** This is the part that matters most. A search
  that fails gives an error that somebody sees. A filter that fails may let everything through: Coral,
  the comments of many newspapers, writes "could not determine comment toxicity" in its log and goes on
  with the comment
  ([its code](https://github.com/coralproject/talk/blob/main/server/src/core/server/services/comments/pipeline/phases/toxic.ts)).
- **An address that answers is not a service that works.** GitHub [retired GitHub
  Models](https://github.blog/changelog/2026-07-30-github-models-is-now-retired/) on 30 July 2026, and its address says
  `200 OK` to everything. GitHub's own [ai-moderator](https://github.com/github/ai-moderator), which looks for spam in issues,
  asks there. I gave it an obvious one on 29 December: "No spam or AI-generated content detected ✅", and the check was green. The
  repository is archived, and its page does not say that it stopped working.
- Move to the service that its maker recommends, if there is one (`Instead:`), or to another.
- If the call is in a package, look for a newer release, or for a setting that chooses another service.

## The three answers

1. **Your code calls it.** One of your files has the address of the service, or a call of its library that
   only goes there, such as `client.beta.threads`. Any language, and settings files. Your tests, comments
   and lockfiles are left out.
2. **It cannot tell.** The line may go to another service, which stays. `/rest/api/2/search` is gone from
   Jira Cloud, and it is there in a Jira of your own. `client.beta.threads` in a file with `AzureOpenAI`
   goes to Microsoft, which has its own dates. An address in a JSON file may be only data.
3. **A package has code for it.** It matters if you use that part of the package. It says so when your code
   imports the class or the function with the call. In Python packages, the parts that your code does not
   load are behind `--all`.

## Options and exit codes

```bash
depquiet services ../other            # another project
depquiet services --within 30         # look 30 days ahead instead of 90
depquiet services --within 0          # only what is off today
depquiet services --env ~/envs/app    # the environment to read, if it is not .venv or the active one
depquiet services --exclude 'docs/*'  # leave out files of yours (can be repeated)
depquiet services --all               # every place
depquiet services --list              # the services that it knows, with their dates and pages
depquiet services --json
```

Exit codes: `0` your code calls none, `1` your code calls one that is off or goes in the next days (the
first answer), `2` there is no such project or environment. The other two answers do not change it.

## What it does not see

- **A service that is not in its list.** There are few, and thousands that it does not know. If one that
  you use has a last day, [tell me](https://github.com/samuelrojas-dev/depquiet/issues) with the page where
  its maker says it.
- An address that your program puts together from pieces, or that comes from a variable of the environment.
- A server of yours that answers like the service, at another address: a call of the library, such as
  `client.beta.threads`, looks the same.
- Packages of other languages. It reads your own Go, Ruby or PHP, and not the packages that you installed
  for them.

## Where the dates come from

From the page where each maker announced it, which the report and `--list` show. Makers move these days:
Google said for a long time that Firebase Dynamic Links would go on 25 August 2025, and now it says 11 January 2027. In December 2026 it took away the day of Google Fit, which is not in the list for that. So a program looks at every page once a week, and says which
ones do not have the day of the list any more ([it](../corrections/services.py)). Hugging Face gave no day for
its old address, that I know: the one in the list is the first report that I found, and nothing answers there now.

For the models of OpenAI, Anthropic and Google there is [`depquiet models`](models.md).
