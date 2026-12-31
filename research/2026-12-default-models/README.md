# Which AI model do you get when you do not choose one?

`ChatOpenAI()` names no model, so langchain-openai chooses one for you: `gpt-3.5-turbo`. OpenAI switched it off on
23 October 2026, and the call gets an error. On **14 January 2027** OpenAI
[switches off](https://developers.openai.com/api/docs/deprecations) four more, `gpt-4o`, `gpt-4o-mini`, `gpt-4.1` and
`gpt-4.1-mini`, and there are packages that choose those.

I ran 28 programs that choose no model, each with the newest version of its package on 24 December 2026, and wrote down
the model that they ask for.

**Results**

- **16 of the 28 packages ask for a model that is off already.** Among them are LangChain, LlamaIndex, MLflow and mem0,
  and packages of Google, Amazon, Microsoft and Hugging Face. One of those models has been off since October 2025.
- **6 more ask for one that goes on 14 January or on 26 February**, and so do two of the 16, in another call.
- 6 ask for one with no last day.
- In the 15,000 most downloaded packages of PyPI, **128 have a default like these** somewhere: 82 have one that is off,
  and 77 have one of the four that go on 14 January.

An error is the good case. A guard that asks one of these models [may let everything through
instead](../2026-12-ai-guards/README.md).

To see it for your own packages, paste your `requirements.txt` in [this page](https://samuelrojas-dev.github.io/depquiet/). To
look inside the ones that you installed:

```sh
uvx depquiet models
```

## What each one asks for

**Off already on 24 December 2026**

| Package | What the program calls | Asks for | Off since |
|---|---|---|---|
| [langchain-openai](https://pypi.org/project/langchain-openai/) 1.8.11 | `ChatOpenAI()` | `gpt-3.5-turbo` | 23 October 2026 |
| [llama-index](https://pypi.org/project/llama-index/) 0.14.26 | `index.as_query_engine().query()` | `gpt-3.5-turbo` | 23 October 2026 |
| [llama-index-llms-openai](https://pypi.org/project/llama-index-llms-openai/) 0.9.1 | `OpenAI()` | `gpt-3.5-turbo` | 23 October 2026 |
| [mlflow](https://pypi.org/project/mlflow/) 3.19.0 | `answer_similarity()` | `gpt-4` | 23 October 2026 |
| [google-adk](https://pypi.org/project/google-adk/) 2.17.1 | `AnthropicLlm()` | `claude-sonnet-4-20250514` | 15 June 2026 |
| [google-adk](https://pypi.org/project/google-adk/) 2.17.1 | `OpenAIResponsesLlm()` | `gpt-5` | 11 December 2026 |
| [mem0ai](https://pypi.org/project/mem0ai/) 2.2.1 | `Memory()` | `gpt-5-mini` | 11 December 2026 |
| [smolagents](https://pypi.org/project/smolagents/) 1.26.2 | `LiteLLMModel()` | `claude-3-5-sonnet-20240620` | 28 October 2025 |
| [strands-agents-tools](https://pypi.org/project/strands-agents-tools/) 0.9.0 | `create_model(provider="openai")` | `o4-mini` | 23 October 2026 |
| [aider-chat](https://pypi.org/project/aider-chat/) 0.86.2 | aider, with only an Anthropic key | `claude-sonnet-4-5` | 30 November 2026 |
| [vanna](https://pypi.org/project/vanna/) 2.0.2 | `OpenAILlmService()` | `gpt-5` | 11 December 2026 |
| [crewai-tools](https://pypi.org/project/crewai-tools/) 1.15.54 | `DallETool()` | `dall-e-3` | 12 May 2026 |
| [neo4j-graphrag](https://pypi.org/project/neo4j-graphrag/) 1.24.0 | `GeminiLLM()` | `gemini-2.0-flash` | 1 June 2026 |
| [prompty](https://pypi.org/project/prompty/) 2.1.2 | a prompt that names no model | `gpt-4` | 23 October 2026 |
| [meilisearch](https://pypi.org/project/meilisearch/) 0.43.2 | `client.create_chat_completion()` | `gpt-3.5-turbo` | 23 October 2026 |
| [django-rosetta](https://pypi.org/project/django-rosetta/) 0.10.4 | `translate_by_openai()` | `gpt-3.5-turbo-instruct` | 28 September 2026 |
| [deep-translator](https://pypi.org/project/deep-translator/) 1.11.4 | `ChatGptTranslator()` | `gpt-3.5-turbo` | 23 October 2026 |

**Goes soon**

| Package | What the program calls | Asks for | Goes on |
|---|---|---|---|
| [chonkie](https://pypi.org/project/chonkie/) 1.7.0 | `OpenAIGenie()` | `gpt-4.1` | 14 January 2027 |
| [google-adk](https://pypi.org/project/google-adk/) 2.17.1 | `OpenAILlm()` | `gpt-4o` | 14 January 2027 |
| [graphifyy](https://pypi.org/project/graphifyy/) 0.9.133 | `graphify extract --backend openai` | `gpt-4.1-mini` | 14 January 2027 |
| [langsmith](https://pypi.org/project/langsmith/) 0.18.3 | `LLMEvaluator()` | `gpt-4o` | 14 January 2027 |
| [livekit-plugins-openai](https://pypi.org/project/livekit-plugins-openai/) 1.9.7 | `openai.LLM()` | `gpt-4.1` | 14 January 2027 |
| [mlflow](https://pypi.org/project/mlflow/) 3.19.0 | `Safety()`, `Correctness()` | `gpt-4.1-mini` | 14 January 2027 |
| [pipecat-ai](https://pypi.org/project/pipecat-ai/) 1.19.0 | `OpenAILLMService()` | `gpt-4.1` | 14 January 2027 |
| [SpeechRecognition](https://pypi.org/project/SpeechRecognition/) 3.18.1 | `recognizer.recognize_openai()` | `whisper-1` | 26 February 2027 |

**With no last day**

| Package | What the program calls | Asks for |
|---|---|---|
| [haystack-ai](https://pypi.org/project/haystack-ai/) 3.6.0 | `OpenAIChatGenerator()` | `gpt-5.6-terra` |
| [crewai](https://pypi.org/project/crewai/) 1.15.54 | `Agent()` | `gpt-6-luna` |
| [openai-agents](https://pypi.org/project/openai-agents/) 0.30.0 | `Agent()` | `gpt-5.6-luna` |
| [agno](https://pypi.org/project/agno/) 3.3.6 | `Agent()` | `gpt-5.4` |
| [deepeval](https://pypi.org/project/deepeval/) 4.3.7 | `AnswerRelevancyMetric()` | `gpt-5.4` |
| [langextract](https://pypi.org/project/langextract/) 1.7.3 | `extract()` | `gemini-3.5-flash` |

The version is the newest one on 24 December, and the programs are in [`programs/`](programs). All of them let you choose
another model.

I did not run google-adk's fourth class, `Claude()`, because it asks Vertex AI and not the maker of the model. Its default
is `claude-3-5-sonnet-v2@20241022`, and
[Google Cloud's own page](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/deprecations/partner-models) gives 19
February 2026 as its last day.

## Who is changing it

On 25 December I looked at the code in the repository of each of the 22 that have a last day, and at its open pull
requests:

- **Changed there, and not released yet:** mem0ai, and mlflow's `Safety()` and `Correctness()`. Both ask for `gpt-6-luna`
  now.
- **Somebody proposes it:** google-adk, only for `OpenAIResponsesLlm`
  ([#8598](https://github.com/google/adk-python/pull/8598)), crewai-tools
  ([#10106](https://github.com/crewAIInc/crewAI/pull/10106)), neo4j-graphrag
  ([#698](https://github.com/neo4j/neo4j-graphrag-python/pull/698)), meilisearch
  ([#1299](https://github.com/meilisearch/meilisearch-python/pull/1299)), deep-translator
  ([#317](https://github.com/nidhaloff/deep_translator/pull/317)), livekit-plugins-openai
  ([#9417](https://github.com/livekit/agents/pull/9417)) and graphifyy
  ([#5954](https://github.com/Graphify-Labs/graphify/pull/5954)).
- **I found no change:** langchain-openai, llama-index, mlflow's `answer_similarity()`, google-adk's `AnthropicLlm`,
  `OpenAILlm` and `Claude`, smolagents, strands-agents-tools, aider-chat, vanna, prompty (only for its default of Anthropic,
  in [#597](https://github.com/microsoft/prompty/pull/597)), django-rosetta, chonkie, langsmith, pipecat-ai and
  SpeechRecognition.

I did not look at their issues. That day I opened one for google-adk
([#8949](https://github.com/google/adk-python/issues/8949)) and one for prompty
([#627](https://github.com/microsoft/prompty/issues/627)). If one has changed since, please
[open an issue](https://github.com/samuelrojas-dev/depquiet/issues) and I will write it here.

## In the most downloaded packages

I read the Python files of the newest release of each of the
[15,000 most downloaded packages](https://github.com/hugovk/top-pypi-packages) of PyPI on 25 December, with the reader of
`depquiet models` and without running them ([`survey.py`](survey.py)). 14,738 could be read; 252 are bigger than 45 MB.

In 128 of them a class, a function or a setting has as its default a model that is off or goes in January. Each one, with
the file and the line, is in [`survey.csv`](survey.csv). A default is not a call: many are in a part that few people
use, and it changes nothing if you always choose.

I looked at one place of each of the 128 by hand. Two only count tokens with that name, and one is for Google Cloud, which
has its own dates. About a dozen send the name to a service of the same company, which could change it on the way.

## A week later

On 31 December, 14 days before the shutdown, I read the newest releases of the same 128 packages again.

- **73 of them have a default that goes on 14 January.** A week before it was 77.
- Five do not have it any more: chonkie, django-cfg, livekit-plugins-openai, prompty and sqlframe. One that did not have it,
  local-operator, has it now.
- **20 packages published a new version in that week and still have it.**

Microsoft [took the default models out of Prompty](https://github.com/microsoft/prompty/pull/643) after the issue that I opened
on 25 December. Each place is in [`survey-2026-12-31.csv`](survey-2026-12-31.csv). I did not read the other packages of the
15,000 again, so there may be new ones.

## What to do

- **You use one of them.** Choose the model, in the call or in the settings of the package. It is one word, and it stays
  right when the package changes its mind.
- **You make one.** Every default of this kind has a last day. Ask for the model when nobody gives one, or look at the
  dates of the providers before each release.
  [`corrections/ai_models.py`](../../corrections/ai_models.py) reads OpenAI's and Anthropic's from their own packages.
- **You review a project.** A search for `gpt-4o` in its files does not find the model that a package chooses.
  `depquiet models` reads both ([how, and what it does not see](../../docs/models.md)).

## How it was measured

[`run.py`](run.py) installs each package in a new environment and runs its program against a stand-in for the APIs of
OpenAI, Anthropic and Google on the same computer, which writes down the model of each call. Like the real APIs, it
answers 404 for a model that is off (this is [what OpenAI's
says](https://community.deeplearning.ai/t/l1-router-engine-notebook-model-has-been-deprecated/896470) for
`gpt-3.5-turbo`). No call left for an AI provider, and no key was used.

Then `depquiet models` read the same programs without running them. Of the 25 models with a last day, it was sure of 14,
gave 10 as a default of a package, and missed one, of a program that is run and not imported. It was sure of nothing that
did not happen. Part of it was written with some of these packages at hand, so expect a bit less in others. Everything is
in [`results.csv`](results.csv).

- The packages are not a random sample. I took well-known ones whose code names a model with a last day, and six whose
  default is a new one, to see that they were left alone.
- One call was tried in each, the shortest one that a person would write. The same package can choose another model in
  another class: google-adk has four, and I ran three.
- An error is what the stand-in gives. Some packages could answer it by trying another model. None of these did.
- The dates are the ones of the makers' own APIs. Azure, Amazon Bedrock and Vertex AI have others.

## Older versions

Many projects have an older version of these packages. [`history.py`](history.py) reads those too, for the 738 of the
15,000 that work with AI models: 12 releases of each one since January 2024, and the ones in between until it has the
first release of each change. [`history.csv`](history.csv) has what each one asks for, and since when. It is what [the
page](https://samuelrojas-dev.github.io/depquiet/) knows. It also has six packages whose newest release was too large
for the count above: daft, litellm, litellm-core, nanobot-ai, open-webui and openviking.

**When a model goes, two of every three packages are late.** For each of the 33 days on which a model was switched off
since September 2024, I took the packages that had it as a default in the year before. On that day, 157 of the 232 (68%)
still had it in their newest release ([`in_time.py`](in_time.py)). These are the largest days:

| The day | Models | Packages that still had one |
|---|---|---|
| 1 June 2026 | `gemini-2.0-flash` | 8 of 16 |
| 15 June 2026 | `claude-sonnet-4`, `claude-opus-4` | 12 of 17 |
| 23 October 2026 | `gpt-3.5-turbo`, `gpt-4` and others | 37 of 43 |
| 30 November 2026 | `claude-sonnet-4-5` | 9 of 15 |
| 11 December 2026 | `gpt-5`, `gpt-5-mini`, `gpt-5-nano` | 17 of 29 |

Others did change: 61 packages had one of these models in an older release and have none in the newest one. Among them
are openai-agents (none since 0.28.0) and pydantic-ai-slim.

To check it, I ran six older releases as above, each one with the packages of its time where the newest ones do not work
with it. Each one asked for the model that `history.csv` says:

| Package | What the program calls | It asks for |
|---|---|---|
| crewai 0.150.0 | `Agent()` | `gpt-4o-mini` |
| crewai 1.10.0 | `Agent()` | `gpt-4.1-mini` |
| haystack-ai 2.18.0 | `OpenAIChatGenerator()` | `gpt-4o-mini` |
| mem0ai 0.1.118 | `Memory()` | `gpt-4o-mini` |
| mem0ai 1.0.5 | `Memory()` | `gpt-4.1-nano-2025-04-14` |
| openai-agents 0.9.0 | `Agent()` | `gpt-4.1` |

[model-shutdown-check](https://github.com/PurcarasPaul/model-shutdown-check), which was made apart from this, has the
same releases for the changes in these four. A default that came and went between two of the releases that were read can
be missing.

## What was known

That libraries do this is not new. Before the shutdown of October,
[one article](https://ortamarco.me/en/blog/what-breaks-openai-gpt-4-shutdown-october-23/) listed the defaults of LangChain
and LlamaIndex, and
[another](https://pub.towardsai.net/langchain-and-llamaindex-still-default-to-gpt-3-5-turbo-openai-turns-it-off-in-16-days-e28456aa7892)
made seven calls with those and other libraries: four asked for a model that was gone or about to go. There are also
several tools that look for old models in your own code ([some of them](../../docs/models.md#other-tools)). I found none
that reads the packages that you install, and no count like this one. The closest one is
[model-shutdown-check](https://github.com/PurcarasPaul/model-shutdown-check), from 22 December: a page with the OpenAI
model that 16 libraries choose, version by version, also of JavaScript, Java and Ruby. I found it on 25 December, after
I wrote this. If you know another one, tell me and I will link it.
