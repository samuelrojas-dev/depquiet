import os

import meilisearch

client = meilisearch.Client(os.environ["OPENAI_BASE_URL"].removesuffix("/v1"), "key")
for part in client.create_chat_completion("docs", [{"role": "user", "content": "hi"}]):
    print(part)
