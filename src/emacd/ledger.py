"""Persistent evidence, execution statuses and cost accounting."""
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import time

STATUSES = {"SUCCESS", "PARTIAL", "TIMEOUT", "ERROR", "UNSUPPORTED", "SKIPPED"}


def fingerprint(*items):
    return hashlib.sha256(json.dumps(items, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def file_hash(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, path)


class Ledger:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.events = []
        self.evidence = {}
        self.stage_state = {}
        self.started = time.monotonic()

    def log(self, name, event):
        with (self.root / name).open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, ensure_ascii=False) + "\n")

    def event(self, kind, stage, **fields):
        row = {"timestamp": datetime.now(timezone.utc).isoformat(), "kind": kind, "stage": stage, **fields}
        self.events.append(row)
        self.log("events.jsonl", row)
        return row

    @contextmanager
    def stage(self, name):
        start = time.monotonic()
        self.stage_state[name] = {
            "status": "RUNNING",
            "started_at": datetime.now(timezone.utc).isoformat(),
        }
        save(self.root / "stage_state.json", self.stage_state)
        self.event("stage_start", name)
        try:
            yield
        except Exception as exc:
            wall = time.monotonic() - start
            self.stage_state[name].update(
                status="ERROR", wall_seconds=wall,
                ended_at=datetime.now(timezone.utc).isoformat(),
                error_type=type(exc).__name__,
            )
            save(self.root / "stage_state.json", self.stage_state)
            self.event("stage_end", name, status="ERROR", wall_seconds=wall)
            raise
        else:
            wall = time.monotonic() - start
            self.stage_state[name].update(
                status="SUCCESS", wall_seconds=wall,
                ended_at=datetime.now(timezone.utc).isoformat(),
            )
            save(self.root / "stage_state.json", self.stage_state)
            self.event("stage_end", name, status="SUCCESS", wall_seconds=wall)

    def add(self, result, predicate, sites=(), fact=None, observation="OBSERVED", limitations=()):
        if result["status"] not in ("SUCCESS", "PARTIAL"):
            raise ValueError("Execution without a usable artifact cannot establish a fact")
        if observation not in {"OBSERVED", "NOT_OBSERVED", "INCONCLUSIVE"}:
            raise ValueError("Invalid evidence observation")
        eid = "ev_" + fingerprint(result["artifact_sha256"], predicate, sites, fact, observation)[:32]
        if eid not in self.evidence:
            value = {"evidence_id": eid, "predicate": predicate, "site_ids": list(sites),
                     "fact": fact, "status": result["status"], "observation": observation,
                     "verified": True, "limitations": list(limitations),
                     "covered_scope": result.get("scope", {}),
                     "provenance": {k: result[k] for k in (
                        "tool", "status", "artifact", "artifact_sha256", "scope", "config_id"
                     )}}
            self.evidence[eid] = value
            self.log("evidence_ledger.jsonl", value)
        return eid

    def task(self, value):
        """Persist the immutable task contract before dispatch."""
        self.log("task_ledger.jsonl", value)
        self.event("task_registered", "controller", task_id=value["task_id"],
                   target_tier=value["target_tier"], tool=value["tool"],
                   dedupe_key=value["dedupe_key"], cost_units=value["cost_units"])

    def metrics(self):
        stages = defaultdict(lambda: {"wall_seconds": 0., "llm_calls": 0, "llm_retries": 0,
                                      "llm_failures": 0, "llm_failed_operations": 0, "llm_usage_missing_calls": 0,
                                      "input_tokens": 0, "output_tokens": 0, "llm_wall_seconds": 0.,
                                      "llm_input_usage_missing_calls": 0, "llm_output_usage_missing_calls": 0,
                                      "reasoning_tokens": 0, "cached_input_tokens": 0, "reported_total_tokens": 0,
                                      "tool_calls": 0, "tool_failures": 0, "cache_hits": 0, "cache_lookup_misses": 0,
                                      "tool_wall_seconds": 0., "tool_cpu_seconds_recorded": 0.,
                                      "tool_cpu_missing_calls": 0})
        for e in self.events:
            r = stages[e["stage"]]
            if e["kind"] == "stage_end":
                r["wall_seconds"] += e["wall_seconds"]
            if e["kind"] == "llm_attempt":
                r["llm_calls"] += 1
                r["llm_retries"] += e["attempt"] > 1
                r["llm_failures"] += e["status"] != "SUCCESS"
                r["llm_usage_missing_calls"] += e["input_tokens"] is None or e["output_tokens"] is None
                r["input_tokens"] += e["input_tokens"] or 0
                r["output_tokens"] += e["output_tokens"] or 0
                r["llm_input_usage_missing_calls"] += e["input_tokens"] is None
                r["llm_output_usage_missing_calls"] += e["output_tokens"] is None
                r["reasoning_tokens"] += e.get("reasoning_tokens") or 0
                r["cached_input_tokens"] += e.get("cached_input_tokens") or 0
                r["reported_total_tokens"] += e.get("total_tokens") or 0
                r["llm_wall_seconds"] += e["wall_seconds"]
            if e["kind"] == "llm_operation" and e["status"] != "SUCCESS":
                r["llm_failed_operations"] += 1
            if e["kind"] == "tool":
                r["tool_calls"] += 1
                r["tool_failures"] += e["status"] in {"ERROR", "TIMEOUT", "UNSUPPORTED"}
                r["cache_hits"] += e["cache_hit"]
                r["cache_lookup_misses"] += bool(e.get("cache_only") and not e["cache_hit"])
                r["tool_wall_seconds"] += e["wall_seconds"]
                if not e["cache_hit"] and e["status"] != "SKIPPED":
                    r["tool_cpu_seconds_recorded"] += e["cpu_seconds"] or 0
                    r["tool_cpu_missing_calls"] += e["cpu_seconds"] is None
        total = {k: sum(x[k] for x in stages.values()) for k in next(iter(stages.values()), {})}
        total["wall_seconds"] = time.monotonic() - self.started
        return {"total": total, "stages": dict(stages), "evidence_count": len(self.evidence)}
