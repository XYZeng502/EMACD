"""Bind tool-owned contract fields without inventing evidence or model judgments."""
from copy import deepcopy
import re
from .audit_packet import EXPECTED

def bind_value_contract(value, packet):
    value = deepcopy(value)
    tasks = {t["id"]: t for t in packet["task_options"]}
    gaps = {g["id"]: g for g in packet["gap_snapshot"]}
    selected = value.get("selected_task_ids")
    plans = value.get("task_benefits")
    changes = []
    if not isinstance(selected, list) or not isinstance(plans, list):
        return value, changes
    for plan in plans:
        if not isinstance(plan, dict):
            raise ValueError("INVALID_VALUE_PLAN")
        identity = plan.get("task_id")
        if identity not in selected or identity not in tasks:
            continue
        task = tasks[identity]
        if gaps.get(task["gap_id"], {}).get("disposition") != "ACTIONABLE":
            raise ValueError("TASK_WITHOUT_ACTIONABLE_GAP")
        expected = EXPECTED[task["tool"]]
        supplied = plan.get("expected_predicate")
        if supplied != expected:
            # A single exact symbolic token inside prose is unambiguous; a different
            # predicate or multiple tokens must still fail validation.
            tokens = {p for p in set(EXPECTED.values()) if isinstance(supplied, str)
                      and re.search(r"(?<![A-Z_])"+re.escape(p)+r"(?![A-Z_])", supplied)}
            if supplied is not None and tokens != {expected}:
                raise ValueError("UNSUPPORTED_EXPECTED_PREDICATE")
            plan["expected_predicate"] = expected
            changes.append({"task_id": identity, "field": "expected_predicate", "source": "registered_tool_contract"})
        blockers = value.get("blocking_gap_ids")
        if isinstance(blockers, list) and task["gap_id"] not in blockers:
            blockers.append(task["gap_id"])
            changes.append({"task_id": identity, "field": "blocking_gap_ids", "source": "registered_actionable_task_gap"})
    return value, changes
