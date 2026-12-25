import asyncio

from google.adk.integrations.openai import OpenAILlm, OpenAIResponsesLlm
from google.adk.models.anthropic_llm import AnthropicLlm
from google.adk.models.llm_request import LlmRequest
from google.genai import types


async def ask(model):
    said = types.Content(role="user", parts=[types.Part(text="hi")])
    async for answer in model.generate_content_async(LlmRequest(contents=[said])):
        print(answer.error_message or answer.content)


for model in (AnthropicLlm(), OpenAILlm(), OpenAIResponsesLlm()):
    try:
        asyncio.run(ask(model))
    except Exception as error:
        print(error)
