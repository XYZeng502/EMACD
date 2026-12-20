"""Deterministic artifact, scope, and verdict-grounding checks."""
from pathlib import Path

from .candidate_expansion import verify_route
from .ledger import file_hash, read
from .schemas import VERDICT_LABELS


STRONG_PROGRAM_PREDICATES = {
    "STATIC_POSSIBLE_FLOW", "POSSIBLE_TRIGGER", "LOCAL_ARGUMENT_DEFINITIONS",
    "CROSS_COMPONENT_SIGNAL", "WEBVIEW_STATIC_CONTEXT",
}


def _site_ids(data):
    return {row.get("call_site_id") for row in data.get("sites", []) if isinstance(row, dict)}


def _semantic_support(item, data, operation):
    """Verify that the immutable artifact can actually entail the recorded predicate."""
    predicate, fact = item.get("predicate"), item.get("fact") or {}
    if predicate == "REMOTE_WEB_CONTENT":
        from .remote_web import verify_remote_artifact
        return operation == "remote_web" and verify_remote_artifact(fact,data,item["provenance"]["artifact"],item["provenance"]["scope"])
    sites = set(item.get("site_ids", ()))
    if predicate == "MANIFEST_PROFILE":
        profile = data.get("profile", {})
        return operation == "index" and all(profile.get(key) == value for key, value in fact.items()
                                              if key not in {"components", "omitted_component_count"})
    if predicate == "COMPONENT_PROFILE":
        available = data.get("profile", {}).get("components", [])
        return operation == "index" and fact.get("components") == available[:len(fact.get("components", []))]
    if predicate == "INVOKE_STATEMENT":
        return operation == "index" and sites <= _site_ids(data) and fact.get("call_site_id") in sites
    if predicate in {"METHOD_CONTEXT", "LOCAL_ARGUMENT_DEFINITIONS"}:
        expected = "context" if predicate == "METHOD_CONTEXT" else "slice"
        return (operation == expected and isinstance(data.get("nodes"), list) and fact.get("nodes") == data["nodes"]
                and (expected != "slice" or fact.get("argument") == data.get("argument"))
                and all(fact.get(k) == data[k] for k in
                        ("caller", "target_ordinal", "window_start", "window_end_exclusive", "method_unit_count")
                        if expected == "context" and k in data))
    if predicate == "STATIC_CALL_GRAPH_RELATION":
        return (operation == "graph" and len(sites) == 2
                and sites == {fact.get("seed_site_id"), fact.get("candidate_site_id")}
                and verify_route(fact, data))
    if predicate == "POSSIBLE_TRIGGER":
        available = {(x.get("src"), x.get("dst"), x.get("kind")) for x in data.get("edges", [])}
        claimed = {(x.get("src"), x.get("dst"), x.get("kind")) for x in fact.get("edges", [])}
        return operation == "graph" and isinstance(fact.get("entry"), str) and claimed <= available
    if predicate == "STATIC_POSSIBLE_FLOW":
        def point(value):
            return value.get("caller"), value.get("callee"), value.get("offset")
        claimed = point(fact.get("source", {})), point(fact.get("sink", {}))
        return (operation == "flow" and len(sites) == 2
                and sites == {fact.get("source_site_id"), fact.get("sink_site_id")}
                and any(claimed == (point(x.get("source", {})), point(x.get("sink", {})))
                        and fact.get("path_nodes_available") == x.get("path_nodes_available")
                        and fact.get("path_nodes", []) == x.get("path_nodes", []) for x in data.get("flows", [])))
    if predicate == "WEBVIEW_STATIC_CONTEXT" and operation == "webview":
        target, call = data.get("target", {}), fact.get("call_site", {})
        return (call.get("call_site_id") in sites and len(sites) == 1
                and all(call.get(k) == target.get(k) for k in ("caller", "callee", "offset"))
                and all(fact.get(k) == v for k, v in data.items()))
    if predicate in {"WEBVIEW_STATIC_CONTEXT", "CROSS_COMPONENT_SIGNAL"}:
        call_site = fact.get("call_site") or {}
        return operation == "index" and call_site.get("call_site_id") in sites <= _site_ids(data)
    return False


def verify_evidence(item, apk_sha256):
    provenance = item.get("provenance") or {}
    artifact = Path(provenance.get("artifact", ""))
    scope = provenance.get("scope") or {}
    try:
        valid = bool(
            item.get("verified")
            and provenance.get("status") in {"SUCCESS", "PARTIAL"}
            and scope.get("apk_sha256") == apk_sha256
            and artifact.is_file()
            and file_hash(artifact) == provenance.get("artifact_sha256")
        )
        return valid and _semantic_support(item, read(artifact), scope.get("operation"))
    except (OSError, ValueError, TypeError, KeyError):
        return False


def guard_verdict(report, evidence, apk_sha256):
    if not report or report.get("decision") not in VERDICT_LABELS:
        return "NO_VALID_MODEL_VERDICT"
    support = report["evidence_ids"]
    cited = dict.fromkeys(support + report.get("counterevidence_ids", []))
    if any(x not in evidence or not verify_evidence(evidence[x], apk_sha256) for x in cited):
        return "ARTIFACT_OR_SCOPE_VERIFICATION_FAILED"
    if not support:
        return "NO_SUPPORTING_EVIDENCE"
    if report["decision"] == "MALICIOUS" and not any(evidence[x]["predicate"] in STRONG_PROGRAM_PREDICATES for x in support):
        return "NO_BEHAVIOR_LEVEL_EVIDENCE"
    return None
