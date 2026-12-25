from llama_index.core import Document, VectorStoreIndex

index = VectorStoreIndex.from_documents([Document(text="My dog is called Bob.")])
print(index.as_query_engine().query("What is my dog called?"))
