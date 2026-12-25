from haystack.components.generators.chat import OpenAIChatGenerator
from haystack.dataclasses import ChatMessage

print(OpenAIChatGenerator().run([ChatMessage.from_user("hi")])["replies"][0].text)
