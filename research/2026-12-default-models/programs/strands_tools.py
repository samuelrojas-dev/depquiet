from strands import Agent
from strands_tools.utils.models.model import create_model

for provider in ("anthropic", "openai"):
    try:
        print(Agent(model=create_model(provider=provider), callback_handler=None)("hi"))
    except Exception as error:
        print(provider, error)
