import asyncio

from livekit.agents import llm
from livekit.plugins import openai


async def main():
    chat = llm.ChatContext.empty()
    chat.add_message(role="user", content="hi")
    model = openai.LLM()
    print((await model.chat(chat_ctx=chat).collect()).text)


asyncio.run(main())
