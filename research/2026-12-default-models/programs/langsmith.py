import datetime
import uuid

from langsmith.evaluation.llm_evaluator import CategoricalScoreConfig, LLMEvaluator
from langsmith.schemas import Run

evaluator = LLMEvaluator(
    prompt_template="Is this ok? {outputs}",
    score_config=CategoricalScoreConfig(key="ok", choices=["Y", "N"], description="is it ok"),
    map_variables=lambda run, example: {"outputs": "hi"},
)
number, now = uuid.uuid4(), datetime.datetime.now()
run = Run(id=number, name="a", start_time=now, run_type="chain", inputs={}, trace_id=number, dotted_order="x", outputs={"a": "b"})
print(evaluator.evaluate_run(run))
