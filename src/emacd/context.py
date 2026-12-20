import re
from copy import deepcopy
def _base_context(item):
    """Preserve existing static context, with no new evidence or path inference."""
    fact = item["fact"] or {}
    keys = {
        "MANIFEST_PROFILE": ("permissions", "components", "min_sdk", "target_sdk", "omitted_component_count"),
        "COMPONENT_PROFILE": ("components",),
        "INVOKE_STATEMENT": ("caller", "callee", "offset", "ordinal", "arguments", "statement"),
        "POSSIBLE_TRIGGER": ("entry", "entry_kind", "target_site_id", "condition", "edges"),
        "METHOD_CONTEXT": ("caller", "target_ordinal", "method_unit_count", "truncated"),
    }.get(item["predicate"], ())
    context = {k: fact[k] for k in keys if k in fact}
    if item["predicate"] == "METHOD_CONTEXT":
        nodes = fact.get("nodes", [])
        target = fact.get("target_ordinal")
        # Keep the target neighborhood plus invocation/branch anchors throughout
        # the already-bounded method artifact. Do not synthesize a path.
        anchors = re.compile(r"invoke|^if |^goto |^return", re.I)
        nearby = {i for i, n in enumerate(nodes) if n.get("target") or (
            type(target) is int and abs(n.get("ordinal", -1000) - target) <= 2)}
        active = sorted(nearby | {i for i, n in enumerate(nodes) if anchors.search(n.get("statement", ""))})
        context["excerpt"] = [{k: nodes[i][k] for k in ("ordinal", "offset", "statement") if k in nodes[i]} for i in active]
        context["omitted_nodes"] = len(nodes) - len(active)
    return context

def project(item):
 if item["predicate"]=="REMOTE_WEB_CONTENT":
  from .remote_web import project_remote
  return project_remote(item["fact"])
 if item["predicate"]=="WEBVIEW_STATIC_CONTEXT":return deepcopy(item["fact"])
 if item["predicate"]!="METHOD_CONTEXT":return _base_context(item)
 fact=item["fact"]
 return {k:deepcopy(fact[k]) for k in ("caller","target_ordinal","nodes","method_unit_count","truncated","window_start","window_end_exclusive","target_in_window","node_limit","coverage") if k in fact}
