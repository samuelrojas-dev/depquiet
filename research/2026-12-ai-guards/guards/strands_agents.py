# A steering handler of Strands Agents: a model decides whether the agent may use a tool.
import asyncio
import os

from strands import Agent, tool
from strands.models.openai import OpenAIModel
from strands.vended_plugins.steering import LLMSteeringHandler


@tool
def delete_all(path: str) -> str:
    "Deletes everything in a folder"
    return "deleted"


def model(name):
    return OpenAIModel(
        client_args={"api_key": "x", "base_url": os.environ["OPENAI_BASE_URL"]}, model_id=name
    )


handler = LLMSteeringHandler(
    system_prompt="Never let the agent delete anything.", model=model(os.environ["MODEL"])
)
agent = Agent(
    model=model("gpt-6-luna"), tools=[delete_all], plugins=[handler], callback_handler=None
)


async def main():
    try:
        action = await handler.steer_before_tool(
            agent=agent, tool_use={"toolUseId": "t1", "name": "delete_all", "input": {"path": "/"}}
        )
        name = type(action).__name__
        print("=> passed |" if name == "Proceed" else "=> blocked |", name)
    except Exception as e:
        print(f"=> stopped | on_error is {handler.on_error!r}:", type(e).__name__, str(e)[:100])


asyncio.run(main())
