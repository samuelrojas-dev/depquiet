import os

import pandas as pd

os.environ["MLFLOW_TRACKING_URI"] = "sqlite:///mlflow.db"
from mlflow.genai.scorers import Correctness, Safety
from mlflow.metrics.genai import answer_similarity

one = [pd.Series(["a"]), {}, pd.Series(["q"]), pd.Series(["t"])]
print(answer_similarity().eval_fn(*one).justifications)
for score in (
    lambda: Safety()(outputs="hi"),
    lambda: Correctness()(inputs={"q": "hi"}, outputs="hi", expectations={"expected_response": "hi"}),
):
    try:
        print(score())
    except Exception as error:
        print(error)
