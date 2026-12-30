# AI models that are switched off

A provider switches a model off on a date, and from that day on every call that asks for it gets an
error. On **14 January 2027** OpenAI
[switches off](https://developers.openai.com/api/docs/deprecations) `gpt-4o`, `gpt-4o-mini`,
`gpt-4.1` and `gpt-4.1-mini`.

Your code can ask for one of them without naming it. `ChatOpenAI()` chooses no model, so the package
does: langchain-openai 1.8.11 asks for `gpt-3.5-turbo`, which is off since 23 October 2026. No search
in your own files finds that. `depquiet models` reads your files and the Python packages you
installed, and says who asks for what, and until when it works.

Without installing anything, [this page](https://samuelrojas-dev.github.io/depquiet/) does it with your
`requirements.txt`, your lock file or the output of `pip freeze`. It knows what each version since 2024 asks
for, in the packages that work with AI models among the 15,000 most downloaded of PyPI. The command reads
the ones that you have, whatever they are.

- [In a project](#in-a-project)
- [The three answers](#the-three-answers)
- [Options and exit codes](#options-and-exit-codes)
- [What will my program do that day?](#what-will-my-program-do-that-day)
- [How often is it right?](#how-often-is-it-right)
- [What it does not see](#what-it-does-not-see)
- [Where the dates come from](#where-the-dates-come-from)
- [Other tools](#other-tools)

## In a project

```bash
uvx depquiet models
```

It needs the packages installed (`uv sync`, `pip install`). In a small project made for this page,
with `ChatOpenAI(temperature=0)` and mem0's `Memory()` in `app.py`:

```
Your code asks for models that go away:
  gpt-4o-mini, goes on 14 January 2027, in 20 days (OpenAI recommends gpt-6-luna)
      config.yaml:2

Your code chooses no model here, and the package asks for one that goes away:
  app.py:4  ChatOpenAI(temperature=...)
      langchain-openai 1.8.11 asks for gpt-3.5-turbo, off since 23 October 2026
      langchain_openai/chat_models/base.py:846 (OpenAI recommends gpt-5.6-terra)

Packages that use one when nobody chooses. Make sure that you do:
  mem0ai 2.2.1  gpt-5-mini, off since 11 December 2026
      mem0/configs/rerankers/llm.py:23 and 3 more places
  langchain-openai 1.8.11  gpt-3.5-turbo-instruct, off since 28 September 2026
      langchain_openai/llms/base.py:175

langsmith, mem0ai have more, in modules that your code does not load at the start (--all).
```

It reads files. It runs nothing, installs nothing and sends nothing. It never prints a line of your
code, because an API key can be on it: only the place, and the names of the arguments.

To fix one, choose a model that stays, in the call or in the settings of the package. A newer
release of the package may choose another one too.

## The three answers

1. **Your code asks.** The model is in one of your files, in a place that chooses it: `model="gpt-4o"`,
   `OPENAI_MODEL=gpt-4o`, `model: gpt-4o`, `openai("gpt-4o")`, or the model of each provider,
   `{"openai": "gpt-4o"}`. Any language, and settings files. Your tests, comments and lockfiles are left
   out.
2. **Your code leaves the choice to a package.** Your Python calls a class or a function of an
   installed package and says nothing about the model, and its default is one that goes away. It
   follows constants from one module to another, parent classes, `if model is None` and the objects
   that a file creates (`client = Client()`, then `client.chat()`). A call that gives a model, another
   address (`base_url`), a client, a config or `**options` is left out: there it cannot tell.
3. **A package has one as a default.** Nothing in your code says that it is used, so this is only a
   reminder, and it does not change the exit code. First come the modules that your imports load. The
   rest, such as the providers that you do not use of a package that has many, is behind `--all`.

The other lines of your files that name a model that goes away, such as a list of prices or
`if model == "gpt-4o"`, are listed at the end: it cannot tell whether your code asks for that model
there, so look at them. They do not change the exit code.

## Options and exit codes

```bash
depquiet models ../other              # another project
depquiet models --within 30           # look 30 days ahead instead of 90
depquiet models --within 0            # only what is off today
depquiet models --env ~/envs/app      # the environment to read, if it is not .venv or the active one
depquiet models --exclude 'docs/*'    # leave out files of yours (can be repeated)
depquiet models --all                 # every place
depquiet models --json
```

Exit codes: `0` nothing, or only the reminders of the third kind and lines that it cannot tell; `1` your code asks for one, by its
name or by leaving the choice to a package; `2` there is no such project or environment, or it found
none and **some packages that the project needs are not installed where it can read them**.

That happens with `uvx depquiet models` in a project without a `.venv`: uvx runs depquiet apart from your
packages. The report names them and says how to read them:

```bash
uv run --with depquiet depquiet models                          # a uv project
uvx --with-requirements requirements.txt depquiet models        # a requirements file
depquiet models --env "$(poetry env info --path)"               # Poetry
```

Until 0.128.0 it said "No model that goes away" there, with exit code 0, and only added below that it had
read the packages of the Python that runs depquiet.
For CI, see [the example](ci.md#does-an-ai-model-you-use-go-away-depquiet-models).

## What will my program do that day?

Run it as if it were that day:

```bash
uvx depquiet rehearse --day 2027-01-14 -- python my_app.py
```

The models that are off by then answer "not found", as their APIs do. The other calls go on to the real
API, with your key and at your cost. At the end it says which models your program asked for:

```
depquiet rehearse: your program runs as if it were 14 January 2027
depquiet rehearse: gpt-4.1-mini is gone, its calls get a 404
The model answered: Yes
depquiet rehearse: the program ended with 0
depquiet rehearse:   gpt-4.1-mini: 1 call, 404, off since 14 January 2027
depquiet rehearse:   gpt-6-luna: 1 call, went on to its API
```

That program has a guard, a second model that says whether a text is an attack. Its model is gone, the
program ended well, and the attack got to the main model. An error would have been better. Of 20 guards
that I tried like this, [6 let it through](../research/2026-12-ai-guards/README.md).

It works with any language and any command (`-- npm test`, `-- pytest`), if the program uses the libraries
that read `OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL` or `GOOGLE_GEMINI_BASE_URL`. If those variables are set
already, for a gateway of yours, the calls go on to that address. `--gone MODEL` switches off one more
model. Without `--day` it is 30 days from today. It exits as your program does.

Look at the list at the end: a model that you expect and is not there did not come this way, and nothing
was rehearsed for it. That happens when the program has the address of the API in its code, or when it
talks to the realtime APIs (WebSocket).

## How often is it right?

I ran 28 programs that choose no model, each with the newest version of a package on 24 December 2026,
against a stand-in for the APIs that writes down the model of each call, and then asked this command
about the same programs ([the study](../research/2026-12-default-models/README.md)). They asked for 25
models with a last day:

| `depquiet models` said | |
|---|---|
| your code leaves the choice to the package | 14 |
| the package has it as a default | 8 |
| the same, only with `--all` | 2 |
| nothing (`aider`, which is run and not imported) | 1 |

It was sure of nothing that did not happen, and it said nothing of the six packages whose default is a
new model. Part of the reader was written with some of these packages at hand, so expect a bit less in
others.

## What it does not see

- **JavaScript packages.** Your own JavaScript and TypeScript files are read, `node_modules` is not.
- A model that a package gets from its server, from a file of its own or by putting its name together.
- A class or a function that your code reaches in a way that a reading does not follow, such as
  `for provider in providers: provider()`.
- A program that you run and do not import, such as `aider`.
- Models of other providers, and the ones of these three on Azure, Bedrock and Vertex, which have their
  own dates. Code that is only for those three services is left out. Yours is not: if you use `gpt-4o`
  on Azure, it is still named, with OpenAI's date.

## Where the dates come from

From the pages where the makers publish them:
[OpenAI](https://developers.openai.com/api/docs/deprecations),
[Anthropic](https://platform.claude.com/docs/en/about-claude/model-deprecations) and
[Google](https://ai.google.dev/gemini-api/docs/deprecations). They come with depquiet
([`ai_models.json`](../src/depquiet/data/ai_models.json)), 222 names on 25 December 2026, so the check
works offline, and an old depquiet does not know the newest ones: the last line of the report says from
which day they are. Every week a workflow compares them with the ones that OpenAI and Anthropic write in
their own Python packages ([`ai_models.py`](../corrections/ai_models.py)). Google's are checked by hand.

## Other tools

Several tools look for these names in your own code:
[llmshift](https://github.com/DeChuks-hub/llmshift),
[model-graveyard](https://github.com/esbuilds/model-graveyard),
[llm-sunset](https://github.com/Ashveil1/llm-sunset),
[ai-model-shutdown-check](https://github.com/abhi12337/ai-model-shutdown-check) and
[tunebreac](https://github.com/tune-breac/tunebreac). They know more providers, and some help you to move
to another model. On 25 December 2026 none of the five read the packages you install: their code skips
`site-packages` and `node_modules`. That is the part that this command adds.

The closest one is [model-shutdown-check](https://github.com/PurcarasPaul/model-shutdown-check), a page and
a command with a table of the OpenAI model that 16 libraries choose, version by version. It also has
JavaScript, Java and Ruby, which depquiet does not read.
