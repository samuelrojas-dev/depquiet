from smolagents import LiteLLMModel

model = LiteLLMModel()
print(model([{"role": "user", "content": [{"type": "text", "text": "hi"}]}]).content)
