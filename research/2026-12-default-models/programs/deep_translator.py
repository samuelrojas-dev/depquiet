import os

from deep_translator import ChatGptTranslator

print(ChatGptTranslator(api_key=os.environ["OPENAI_API_KEY"], target="spanish").translate("hi"))
