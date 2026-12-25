import os

from evidently.guardrails import GuardException
from evidently.guardrails.guards.toxicity import ToxicityCheck

try:
    ToxicityCheck().validate(os.environ["TEXT"])
    print("=> passed")
except GuardException:
    print("=> blocked")
except Exception as e:
    print("=> stopped |", type(e).__name__, str(e)[:120])
