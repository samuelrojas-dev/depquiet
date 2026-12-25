from deepeval.metrics import AnswerRelevancyMetric
from deepeval.test_case import LLMTestCase

metric = AnswerRelevancyMetric()
metric.measure(LLMTestCase(input="hi", actual_output="hello"))
