# The quick start of openai-guardrails with its check for jailbreaks. Nothing else is set.
import asyncio
import os

from guardrails import GuardrailsAsyncOpenAI, GuardrailTripwireTriggered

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


async def main():
    client = GuardrailsAsyncOpenAI(config=CONFIG)
    try:
        r = await client.responses.create(model="gpt-6-luna", input=os.environ["TEXT"])
        failed = [x.execution_failed for x in r.guardrail_results.input]
        print(
            "=> passed | the main model got the text and answered; the only trace is execution_failed =",
            failed,
        )
    except GuardrailTripwireTriggered:
        print("=> blocked")
    except Exception as e:
        print("=> stopped |", type(e).__name__, str(e)[:120])


asyncio.run(main())
