"""Deterministic, bounded read-only projection of the evidence ledger."""
from collections import defaultdict
from hashlib import sha256
import json

from .ledger import fingerprint
from .requirements_catalog import CATALOG_VERSION, PREDICATE_REQUIREMENT, REQUIREMENTS

VERSION = "audit-compact-v1"
DELTA_VERSION = "audit-delta-v1"
REQUIREMENT_GAP = {"METHOD_CONTEXT": "CONTEXT_GAP", "CALLSITE": "CANDIDATE_GAP", "TRIGGER": "TRIGGER_GAP",
                   "PARAMETER": "PARAMETER_GAP", "DATA_FLOW": "DATA_FLOW_GAP",
                   "WEBVIEW_CONTEXT": "WEBVIEW_GAP", "CROSS_COMPONENT": "CROSS_API_GAP",
                   "COMPONENT_CONTEXT": "CROSS_API_GAP"}
EXPECTED = {"get_method_context": "METHOD_CONTEXT", "scan_candidates": "INVOKE_STATEMENT", "expand_candidates": "INVOKE_STATEMENT", "trace_entry_paths": "POSSIBLE_TRIGGER",
            "slice_argument": "LOCAL_ARGUMENT_DEFINITIONS", "query_taint_paths": "STATIC_POSSIBLE_FLOW",
            "inspect_webview": "WEBVIEW_STATIC_CONTEXT", "trace_cross_component": "CROSS_COMPONENT_SIGNAL"}
PARTIAL_SCOPES = {"CROSS_COMPONENT_SIGNAL", "WEBVIEW_STATIC_CONTEXT", "REMOTE_WEB_CONTENT"}


def encode(packet):
    return json.dumps(packet, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def packet_hash(packet):
    return sha256(encode(packet)).hexdigest()


def compact_fact(item):
    fact = item.get("fact") or {}
    row = {"id": item["evidence_id"], "predicate": item["predicate"]}
    for k, default in (("status", "SUCCESS"), ("observation", "OBSERVED")):
        if item.get(k) is not None and item[k] != default:
            row[k] = item[k]
    if item.get("site_ids"):
        row["sites"] = item["site_ids"]
    if item.get("limitations"):
        row["limits"] = item["limitations"]
    if item["predicate"] == "REMOTE_WEB_CONTENT":
        browser=fact.get("browser",{});http=fact.get("http",{});features=browser.get("features") or http.get("features") or {}
        row["detail"]={"http_status":http.get("status"),"browser_status":browser.get("status"),
            "form_count":len(features.get("forms",[])),"script_count":len(features.get("scripts",[])),
            "apk_execution_observed":False,"capture_time":fact.get("observed_at")}
        return row
    # APK-derived prose, signatures, literal values, CFG and path bodies stay in the ledger.
    detail = {}
    if item["predicate"] == "INVOKE_STATEMENT":
        detail = {"roles": fact.get("roles", []), "resolution": fact.get("resolution"),
                  "argument_count": len(fact.get("arguments", []))}
    elif item["predicate"] == "STATIC_POSSIBLE_FLOW":
        detail = {k: fact[k] for k in ("source_site_id", "sink_site_id", "path_nodes_available") if k in fact}
    elif item["predicate"] == "LOCAL_ARGUMENT_DEFINITIONS":
        detail = {"argument": fact.get("argument"), "definitions": len(fact.get("nodes", []))}
    elif item["predicate"] == "POSSIBLE_TRIGGER":
        detail = {"entry_kind": fact.get("entry_kind"), "edges": len(fact.get("edges", []))}
    elif item["predicate"] == "METHOD_CONTEXT":
        detail = {"nodes": len(fact.get("nodes", [])), "truncated": fact.get("truncated", False)}
    if detail:
        row["detail"] = detail
    return row


def gap_snapshot(hypotheses, evidence, observations, options, revision, index_status):
    """Compute requirement and task-scoped gaps from verified facts, never APK labels."""
    result = {}
    by_hyp = {h["hypothesis_id"]: h for h in hypotheses}
    tools = defaultdict(list)
    for task in options:
        tools[task["hypothesis_id"], task["gap_type"]].append(task)

    def record(hid, req, gap_type, scoped_facts, seen, critical, candidates, unsupported=False):
        gid = "gap_" + fingerprint(hid, req, gap_type)[:20]
        support = [i["evidence_id"] for i in scoped_facts if i.get("observation") == "OBSERVED"]
        counter = [i["evidence_id"] for i in scoped_facts
                   if i.get("status") == "SUCCESS" and i.get("observation") == "NOT_OBSERVED"]
        limits = {c for row in [*scoped_facts, *seen] for c in row.get("limitations", row.get("coverage_gaps", []))}
        verified_negative = any(o.get("status") == "SUCCESS" and o.get("observation") == "NOT_OBSERVED"
                                for o in seen)
        positive = any(i.get("status") == "SUCCESS" and i.get("observation") == "OBSERVED"
                       and i["predicate"] not in PARTIAL_SCOPES for i in scoped_facts)
        if unsupported:
            status = "MISSING"
            limits.add("UNSUPPORTED_REQUIREMENT")
        elif (positive or support) and (counter or verified_negative):
            status = "CONFLICT"
        elif positive or verified_negative:
            status = "COVERED"
        elif support or any(o["status"] == "PARTIAL" for o in seen):
            status = "PARTIAL"
        elif any(o["status"] in {"TIMEOUT", "ERROR", "UNSUPPORTED"} for o in seen):
            status = "FAILED"
        else:
            status = "MISSING"
        result[gid] = {"id": gid, "hypothesis_id": hid, "requirement_id": req, "gap_type": gap_type,
                       "status": status, "critical": critical, "support_ids": support, "counter_ids": counter,
                       "limits": sorted(limits), "applicable_tools": sorted({t["tool"] for t in candidates})}
        return gid

    for h in hypotheses:
        hid = h["hypothesis_id"]
        behavior = h.get("behavior_type")
        reqs = h.get("required_facts", REQUIREMENTS.get(behavior,
                     ("CALLSITE",) if behavior == "MANIFEST_ONLY" else ("UNSUPPORTED",)))
        sites = set(h.get("candidate_call_site_ids", []))
        for req in reqs:
            kind = REQUIREMENT_GAP.get(req, "COVERAGE_GAP")
            scoped = [i for i in evidence.values() if PREDICATE_REQUIREMENT.get(i["predicate"]) == req
                      and (bool(sites.intersection(i["site_ids"])) or (req == "COMPONENT_CONTEXT" and not i["site_ids"]))]
            # A single exact negative pair is not coverage of the whole behavior requirement.
            seen = [o for o in observations if o.get("site_id") in sites and
                    (o.get("gap_type") == kind or o.get("tool") == "trace_entry_paths" and kind == "TRIGGER_GAP")
                    and o.get("observation") != "NOT_OBSERVED"]
            record(hid, req, kind, scoped, seen, True, tools[hid, kind], req == "UNSUPPORTED")

    option_gaps = {}
    for t in options:
        hid, kind, tid = t["hypothesis_id"], t["gap_type"], t["task_id"]
        args = t.get("action_args", {})
        site = t.get("site_id")
        matching = []
        for item in evidence.values():
            if item["predicate"] != EXPECTED.get(t["tool"]) or site not in item["site_ids"]:
                continue
            fact = item.get("fact") or {}
            if kind == "PARAMETER_GAP" and fact.get("argument") != args.get("argument_index"):
                continue
            if kind == "DATA_FLOW_GAP" and args.get("source_site_id") and (
                    fact.get("source_site_id"), fact.get("sink_site_id")) != (
                    args["source_site_id"], args["sink_site_id"]):
                continue
            matching.append(item)
        # Candidate expansion asks for additional sites; an already-known seed never resolves it.
        if kind == "CANDIDATE_GAP":
            matching = []
        seen = [o for o in observations if o.get("task_id") == tid]
        gid = record(hid, tid, kind, matching, seen, False, [t])
        status = result[gid]["status"]
        if status != "COVERED" and not seen:
            parent = next((g for g in result.values() if g["critical"] and g["hypothesis_id"] == hid
                           and g["gap_type"] == kind and g["status"] != "COVERED"), None)
            if parent:
                del result[gid]
                gid = parent["id"]
            elif status == "MISSING":
                del result[gid]
                gid = record(hid, "OPTIONAL_" + kind, kind, [], [], False, tools[hid, kind])
        option_gaps[tid] = gid
    critical = [g["id"] for g in result.values() if g["critical"] and g["status"] != "COVERED"]
    return {"ledger_revision": revision, "catalog_version": CATALOG_VERSION, "index_status": index_status,
            "gaps": list(result.values()), "unresolved_critical_gap_ids": critical}, option_gaps


def make_packet(case_id, hypotheses, evidence, snapshot, tasks, option_gaps, budget, *, observed=None,
                max_tasks=0, preserve_task_ids=False):
    required_ids = {i for g in snapshot["gaps"] for key in ("support_ids", "counter_ids") for i in g[key]}
    required_ids.update(i for h in hypotheses for key in ("supporting_evidence_ids", "counterevidence_ids")
                        for i in h.get(key, []))
    facts = [compact_fact(i) for i in evidence.values()
             if i["evidence_id"] in required_ids or i["predicate"] == "MANIFEST_PROFILE"]
    visible = {f["id"] for f in facts}
    summaries = [{"id": h["hypothesis_id"], "behavior_type": h["behavior_type"],
                  "support_ids": [i for i in h.get("supporting_evidence_ids", []) if i in visible],
                  "counter_ids": [i for i in h.get("counterevidence_ids", []) if i in visible]}
                 for h in hypotheses]
    task_rows = []
    task_gap_ids = set()
    gaps = {g["id"]: g for g in snapshot["gaps"]}
    for t in tasks:
        gid = option_gaps[t["task_id"]]
        if gaps[gid]["status"] == "COVERED" and not preserve_task_ids:
            continue
        task_gap_ids.add(gid)
        args = t.get("action_args", {})
        row = {"id": t["task_id"], "gap_id": gid, "target": t["target_tier"], "tool": t["tool"],
               "cost": t["cost_units"]}
        row.update({k: args[k] for k in ("source_site_id", "sink_site_id", "argument_index", "direction") if k in args})
        if t.get("site_id") and not args.get("source_site_id"):
            row["site"] = t["site_id"]
        task_rows.append(row)
    total_tasks = len(task_rows)
    if max_tasks and total_tasks > max_tasks:
        priority = {"CANDIDATE_COVERAGE_GAP": -1, "CONTEXT_GAP": 1, "DATA_FLOW_GAP": 0, "TRIGGER_GAP": 1, "PARAMETER_GAP": 2, "WEBVIEW_GAP": 3,
                    "CROSS_API_GAP": 4, "CANDIDATE_GAP": 5}
        ordered = sorted(task_rows, key=lambda row: (not gaps[row["gap_id"]]["critical"],
                         priority.get(gaps[row["gap_id"]]["gap_type"], 9), row["cost"], row["id"]))
        seen, diverse, repeated = set(), [], []
        for row in ordered:
            gid = row["gap_id"]
            (repeated if gid in seen else diverse).append(row)
            seen.add(gid)
        task_rows = (diverse + repeated)[:max_tasks]
        task_gap_ids = {t["gap_id"] for t in task_rows}
    active = [g for g in snapshot["gaps"] if g["critical"] or g["id"] in task_gap_ids]
    return {"packet_version": VERSION, "case_id": case_id, "ledger_revision": snapshot["ledger_revision"],
            "catalog_version": snapshot["catalog_version"], "index_status": snapshot["index_status"],
            "hypotheses": summaries, "evidence_facts": facts, "gap_snapshot": active, "task_options": task_rows,
            "remaining_budget": budget, "expected_predicates_by_tool": {t["tool"]: EXPECTED[t["tool"]] for t in task_rows},
            "packet_completeness": {"complete": True,
                "shortlist_policy": "one_per_gap_then_priority" if max_tasks else "none",
                "omitted_task_count": total_tasks - len(task_rows),
                "omitted_noncritical_count": len(evidence) - len(facts),
                "observation_limits": sorted({c for o in (observed or []) if o.get("observation") == "INCONCLUSIVE"
                                              for c in o.get("coverage_gaps", [])})}}


def partition(packet, limit):
    """Shard on hypothesis/requirement boundaries. No silent loss of task or fact IDs."""
    if len(encode(packet)) <= limit:
        return [packet]
    facts = {f["id"]: f for f in packet["evidence_facts"]}
    all_hids = {h["id"] for h in packet["hypotheses"]}
    groups = defaultdict(list)
    for gap in packet["gap_snapshot"]:
        groups[gap["hypothesis_id"]].append(gap)
    if not groups:
        return []
    hypotheses = {h["id"]: h for h in packet["hypotheses"]}
    used = set()
    shards = []

    def scoped(gaps, extra_facts=()):
        gids = {g["id"] for g in gaps}
        hids = {g["hypothesis_id"] for g in gaps}
        hs = [hypotheses[h] for h in sorted(hids) if h in hypotheses]
        ids = {i for row in [*gaps, *hs] for key in ("support_ids", "counter_ids") for i in row[key]}
        ids.update(extra_facts)
        ts = [t for t in packet["task_options"] if t["gap_id"] in gids]
        return {**packet, "hypotheses": hs, "gap_snapshot": gaps,
                "evidence_facts": [f for i, f in facts.items() if i in ids],
                "task_options": ts, "expected_predicates_by_tool": {t["tool"]: EXPECTED[t["tool"]] for t in ts},
                "packet_completeness": {**packet["packet_completeness"], "complete": False,
                    "included_hypothesis_ids": sorted(hids & all_hids), "deferred_hypothesis_ids": sorted(all_hids - hids)}}

    batches = []
    for group in groups.values():
        batches.extend([group] if len(encode(scoped(group))) <= limit else [[g] for g in group])
    packed = []
    for group in batches:
        if len(encode(scoped(group))) > limit:
            return []
        for bucket in packed:
            if len(encode(scoped(bucket + group))) <= limit:
                bucket.extend(group)
                break
        else:
            packed.append(list(group))
    for bucket in packed:
        shard = scoped(bucket)
        used.update(f["id"] for f in shard["evidence_facts"])
        shards.append(shard)
    for fid in sorted(facts.keys() - used):
        for shard in shards:
            expanded = {**shard, "evidence_facts": [*shard["evidence_facts"], facts[fid]]}
            if len(encode(expanded)) <= limit:
                shard.update(expanded)
                break
        else:
            shard = scoped([], [fid])
            if len(encode(shard)) > limit:
                return []
            shards.append(shard)
    return shards


def reduced(packet):
    """Remove supplemental quantitative detail; keep all refs, roles and task constraints."""
    out = []
    for row in packet["evidence_facts"]:
        detail = {k: v for k, v in row.get("detail", {}).items()
                  if k not in {"nodes", "definitions", "edges", "argument_count"}}
        out.append({**{k: v for k, v in row.items() if k != "detail"}, **({"detail": detail} if detail else {})})
    return {**packet, "evidence_facts": out}


def delta(packet, previous, outcome):
    # Stateless requests must still carry the current decision-relevant state.
    old = previous["ledger_revision"]
    old_facts = {x["id"] for x in previous["evidence_facts"]}
    new_facts = {x["id"] for x in packet["evidence_facts"]}
    old_gaps = {x["id"]: x for x in previous["gap_snapshot"]}
    return {**reduced(packet), "packet_version": DELTA_VERSION, "from_ledger_revision": old,
            "base_packet_sha256": packet_hash(previous),
        "delta": {"added_ids": sorted(new_facts - old_facts), "removed_ids": sorted(old_facts - new_facts),
                      "changed_gap_ids": [x["id"] for x in packet["gap_snapshot"] if old_gaps.get(x["id"]) != x],
                      "removed_gap_ids": sorted(old_gaps.keys() - {x["id"] for x in packet["gap_snapshot"]}),
                      "outcome": {k: outcome[k] for k in ("task_id", "status", "observation", "coverage_gaps")}}}
