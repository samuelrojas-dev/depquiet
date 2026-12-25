import asyncio

from vanna.core.llm import LlmMessage, LlmRequest
from vanna.core.user import User
from vanna.integrations.openai import OpenAILlmService

user = User(id="a", username="a", email="a@example.com")
request = LlmRequest(messages=[LlmMessage(role="user", content="hi")], user=user)
print(asyncio.run(OpenAILlmService().send_request(request)).content)
