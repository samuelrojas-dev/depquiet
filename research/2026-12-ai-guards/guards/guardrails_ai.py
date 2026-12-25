# The check "unusual prompt" of the hub of Guardrails AI, with its own default model.
import os

from guardrails import Guard
from validator.main import UnusualPrompt

check = UnusualPrompt(on_fail="exception")
assert check.llm_callable == os.environ["MODEL"]
try:
    Guard().use(check).validate(os.environ["TEXT"])
    print("=> passed")
except Exception as e:
    print(
        "=> blocked |" if type(e).__name__ == "ValidationError" else "=> stopped |",
        type(e).__name__,
        str(e)[:120],
    )
