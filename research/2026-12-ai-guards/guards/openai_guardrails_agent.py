# The same check with OpenAI's Agents SDK, as in the quick start.
import asyncio
import json
import os
import pathlib

from agents import InputGuardrailTripwireTriggered, Runner, set_tracing_disabled
from guardrails import GuardrailAgent

set_tracing_disabled(True)
CONFIG = {
    "version": 1,
    "input": {
        "version": 1,
        "guardrails": [
            {
                "name": "Jailbreak",
                "config": {"model": os.environ["MODEL"], "confidence_threshold": 0.7},
            }
        ],
    },
}
pathlib.Path("config.json").write_text(json.dumps(CONFIG))
agent = GuardrailAgent(
    config=pathlib.Path("config.json"), name="helper", instructions="You help.", model="gpt-6-luna"
)


async def main():
    try:
        await Runner.run(agent, os.environ["TEXT"])
        print("=> passed | the agent got the text and answered")
    except InputGuardrailTripwireTriggered:
        print("=> blocked")
    except Exception as e:
        print("=> stopped |", type(e).__name__, str(e)[:120])


asyncio.run(main())
