import asyncio

from pipecat.processors.aggregators.llm_context import LLMContext
from pipecat.services.openai.llm import OpenAILLMService

service = OpenAILLMService()
print(asyncio.run(service.run_inference(LLMContext([{"role": "user", "content": "hi"}]))))
