from neo4j_graphrag.llm.google_genai_llm import GeminiLLM

print(GeminiLLM().invoke("hi").content)
