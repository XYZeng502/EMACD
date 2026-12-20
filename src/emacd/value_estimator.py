"""Label-blind action scoring with an optional development-set model."""
import json
from pathlib import Path


FEATURES = ("materiality", "coverage_need", "novelty", "estimated_cost", "repeat_penalty", "failure_risk")
DEFAULT_WEIGHTS = {
    "intercept": 0.0,
    "materiality": 2.0,
    "coverage_need": 1.5,
    "novelty": 1.0,
    "estimated_cost": -1.0,
    "repeat_penalty": -2.0,
    "failure_risk": -1.0,
}


class ValueEstimator:
    def __init__(self, model_path=None):
        self.model_path = str(model_path) if model_path else None
        self.weights = dict(DEFAULT_WEIGHTS)
        self.kind = "prespecified_heuristic"
        if model_path:
            value = json.loads(Path(model_path).read_text(encoding="utf-8"))
            if value.get("features") != list(FEATURES):
                raise ValueError("VALUE_MODEL_FEATURE_MISMATCH")
            weights = value.get("weights")
            if not isinstance(weights, dict) or not all(type(weights.get(k)) in (int, float) for k in ("intercept", *FEATURES)):
                raise ValueError("INVALID_VALUE_MODEL")
            self.weights = {k: float(weights[k]) for k in ("intercept", *FEATURES)}
            self.kind = "development_trained_linear"

    def features(self, task, proposal, executed_tools, executed_tasks=None, failure_rates=None):
        executed_tasks = executed_tasks or set()
        failure_rates = failure_rates or {}
        return {
            "materiality": float(proposal.get("materiality", 1)),
            "coverage_need": 1.0 if task["gap_type"] in {"COVERAGE_GAP", "TOOL_FAILURE", "CANDIDATE_GAP"} else 0.5,
            "novelty": 0.0 if task["tool"] in executed_tools else 1.0,
            "estimated_cost": float(task["cost_units"]),
            "repeat_penalty": 1.0 if task["task_id"] in executed_tasks else 0.0,
            "failure_risk": float(failure_rates.get(task["tool"], 0.0)),
        }

    def score(self, values):
        return self.weights["intercept"] + sum(self.weights[k] * values[k] for k in FEATURES)

    def describe(self):
        return {"kind": self.kind, "model_path": self.model_path, "features": list(FEATURES), "weights": self.weights}
