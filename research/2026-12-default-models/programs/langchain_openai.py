from langchain_openai import ChatOpenAI

print(ChatOpenAI().invoke("hi").content)
