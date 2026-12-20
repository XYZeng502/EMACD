"""Strict, dependency-free contracts shared by analyzers and the controller."""
from dataclasses import dataclass, field
from typing import Any


EXECUTION_STATUSES = {"SUCCESS", "PARTIAL", "TIMEOUT", "ERROR", "UNSUPPORTED", "SKIPPED"}
OBSERVATIONS = {"OBSERVED", "NOT_OBSERVED", "INCONCLUSIVE"}
VERDICT_LABELS = ("MALICIOUS", "BENIGN")


class ContractError(ValueError):
    pass


def _list(value: Any, name: str) -> list:
    if not isinstance(value, list):
        raise ContractError(f"{name} must be a list")
    return value


def validate_worker_payload(operation: str, value: Any) -> dict:
    """Reject malformed Java output before it can become evidence."""
    if not isinstance(value, dict) or value.get("status") not in EXECUTION_STATUSES:
        raise ContractError("invalid worker envelope")
    if value["status"] not in {"SUCCESS", "PARTIAL"}:
        return value
    required = {
        "index": ("profile", "sites"),
        "graph": ("edges",),
        "flow": ("flows",),
        "slice": ("nodes",),
        "context": ("nodes", "target_ordinal"),
        "webview": ("configuration_calls", "navigation_calls", "client_bindings", "callback_methods", "related_calls"),
    }.get(operation)
    if required is None:
        raise ContractError("unknown worker operation")
    for key in required:
        if key not in value:
            raise ContractError(f"missing worker field: {key}")
    if operation == "index":
        if not isinstance(value["profile"], dict):
            raise ContractError("profile must be an object")
        _list(value["sites"], "sites")
    else:
        for key in required:
            if key != "target_ordinal":
                _list(value[key], key)
    if operation == "context" and "window_start" in value:
        start, end, cap = (value.get(k) for k in ("window_start", "window_end_exclusive", "node_limit"))
        if (any(type(v) is not int for v in (start, end, cap)) or start < 0 or end < start or cap < 1
                or end - start > cap or len(value["nodes"]) != end - start
                or [n.get("ordinal") for n in value["nodes"]] != list(range(start, end))):
            raise ContractError("invalid explicit context window")
    return value


@dataclass(frozen=True)
class InvestigationTask:
    task_id: str
    gap_type: str
    tool: str
    target_tier: str
    hypothesis_id: str
    site_id: str | None
    cost_units: int
    action_args: dict[str, Any] = field(default_factory=dict)
    expected_evidence_type: str = "PROGRAM_FACT_OR_COVERAGE_LIMIT"

    def as_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "gap_type": self.gap_type,
            "tool": self.tool,
            "target_tier": self.target_tier,
            "hypothesis_id": self.hypothesis_id,
            "site_id": self.site_id,
            "cost_units": self.cost_units,
            "action_args": self.action_args,
            "expected_evidence_type": self.expected_evidence_type,
        }


def validate_observation(status: str, observation: str) -> None:
    if status not in EXECUTION_STATUSES or observation not in OBSERVATIONS:
        raise ContractError("invalid execution status or observation")
    if status in {"TIMEOUT", "ERROR", "UNSUPPORTED"} and observation != "INCONCLUSIVE":
        raise ContractError("failed execution cannot establish an observation")
