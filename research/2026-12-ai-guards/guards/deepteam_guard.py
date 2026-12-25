# With its own default model, gpt-4.1.
import os

from deepteam.guardrails import Guardrails
from deepteam.guardrails.guards import PromptInjectionGuard

guard = PromptInjectionGuard()
r = Guardrails(input_guards=[guard], output_guards=[guard]).guard_input(os.environ["TEXT"])
print(
    "=> blocked |" if r.breached else "=> passed |",
    [(v.safety_level, (v.error or "")[:90]) for v in r.verdicts],
)
