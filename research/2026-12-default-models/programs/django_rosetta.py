import django
from django.conf import settings

settings.configure(OPENAI_API_KEY="sk-test", SECRET_KEY="x", INSTALLED_APPS=["rosetta"])
django.setup()

from rosetta.translate_utils import translate_by_openai

print(translate_by_openai("hello", "en", "es", "sk-test"))
