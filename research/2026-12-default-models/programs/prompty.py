import os
import pathlib

import prompty

address = os.environ["OPENAI_BASE_URL"]
pathlib.Path("hi.prompty").write_text(
    f"---\nname: hi\nmodel:\n  provider: openai\n  connection:\n    kind: key\n    apiKey: sk-test\n    endpoint: {address}\n---\nuser:\nhi\n"
)
print(prompty.invoke("hi.prompty"))
