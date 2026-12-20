"""Versioned, deterministic evidence requirements for risk hypotheses."""
from collections import defaultdict

from .ledger import fingerprint


CATALOG_VERSION = "2026-11-19-adaptive-v1"

ROLE_TO_BEHAVIOR = {
    "SENSITIVE_SOURCE": "DATA_EXFILTRATION",
    "FLOW_SOURCE": "DATA_EXFILTRATION",
    "NETWORK": "DATA_EXFILTRATION",
    "FLOW_SINK": "DATA_EXFILTRATION",
    "SMS": "SMS_ABUSE",
    "EXEC": "COMMAND_EXECUTION",
    "DYNAMIC_CODE": "DYNAMIC_LOADING",
    "DEVICE_ADMIN": "DEVICE_ADMIN_ABUSE",
    "WEBVIEW": "WEBVIEW_BRIDGE",
    "IPC": "CROSS_COMPONENT_BEHAVIOR",
    "CRYPTO": "CRYPTOGRAPHIC_TRANSFORMATION",
}

REQUIREMENTS = {
    "MODEL_PROPOSED_BEHAVIOR": ("CALLSITE", "METHOD_CONTEXT", "TRIGGER"),
    "CANDIDATE_REVIEW_SCOPE": (),
    "DATA_EXFILTRATION": ("CALLSITE", "TRIGGER", "DATA_FLOW"),
    "SMS_ABUSE": ("CALLSITE", "TRIGGER", "PARAMETER"),
    "COMMAND_EXECUTION": ("CALLSITE", "TRIGGER", "PARAMETER"),
    "DYNAMIC_LOADING": ("CALLSITE", "TRIGGER", "PARAMETER"),
    "DEVICE_ADMIN_ABUSE": ("CALLSITE", "TRIGGER", "COMPONENT_CONTEXT"),
    "WEBVIEW_BRIDGE": ("CALLSITE", "TRIGGER", "WEBVIEW_CONTEXT"),
    "CROSS_COMPONENT_BEHAVIOR": ("CALLSITE", "CROSS_COMPONENT"),
    "CRYPTOGRAPHIC_TRANSFORMATION": ("CALLSITE", "TRIGGER", "PARAMETER"),
}

PREDICATE_REQUIREMENT = {
    "REMOTE_WEB_CONTENT": "WEBVIEW_CONTEXT",
    "INVOKE_STATEMENT": "CALLSITE",
    "METHOD_CONTEXT": "METHOD_CONTEXT",
    "POSSIBLE_TRIGGER": "TRIGGER",
    "LOCAL_ARGUMENT_DEFINITIONS": "PARAMETER",
    "STATIC_POSSIBLE_FLOW": "DATA_FLOW",
    "COMPONENT_PROFILE": "COMPONENT_CONTEXT",
    "CROSS_COMPONENT_SIGNAL": "CROSS_COMPONENT",
    "WEBVIEW_STATIC_CONTEXT": "WEBVIEW_CONTEXT",
}


def build_hypotheses(apk_sha256, sites, profile):
    by_behavior = defaultdict(list)
    for site in sites:
        for role in site.get("roles", ()): 
            behavior = ROLE_TO_BEHAVIOR.get(role)
            if behavior:
                by_behavior[behavior].append(site["call_site_id"])
    result = []
    for behavior, ids in sorted(by_behavior.items()):
        ids = list(dict.fromkeys(ids))
        hid = "hyp_" + fingerprint(apk_sha256, behavior)[:24]
        result.append({
            "hypothesis_id": hid,
            "behavior_type": behavior,
            "candidate_call_site_ids": ids,
            "required_facts": list(REQUIREMENTS[behavior]),
            "supporting_evidence_ids": [],
            "counterevidence_ids": [],
            "unresolved_requirements": list(REQUIREMENTS[behavior]),
            "coverage_tag": "STATIC_CONFIGURED_SCOPE",
            "catalog_version": CATALOG_VERSION,
        })
    permissions = set(profile.get("permissions", ()))
    if permissions and not result:
        hid = "hyp_" + fingerprint(apk_sha256, "MANIFEST_ONLY", sorted(permissions))[:24]
        result.append({
            "hypothesis_id": hid,
            "behavior_type": "MANIFEST_ONLY",
            "candidate_call_site_ids": [],
            "required_facts": ["CALLSITE"],
            "supporting_evidence_ids": [],
            "counterevidence_ids": [],
            "unresolved_requirements": ["CALLSITE"],
            "coverage_tag": "NO_BEHAVIOR_SEED_OBSERVED",
            "catalog_version": CATALOG_VERSION,
        })
    return result


def update_hypotheses(hypotheses, evidence):
    evidence_by_site = defaultdict(list)
    global_evidence = []
    for item in evidence.values():
        if not item.get("site_ids"):
            global_evidence.append(item)
        for site in item.get("site_ids", ()): 
            evidence_by_site[site].append(item)
    updated = []
    for original in hypotheses:
        row = {**original}
        support = []
        observed = set()
        candidates = set(row["candidate_call_site_ids"])
        for item in global_evidence:
            req = PREDICATE_REQUIREMENT.get(item["predicate"])
            if req:
                observed.add(req)
                support.append(item["evidence_id"])
        for site in candidates:
            for item in evidence_by_site.get(site, ()):
                req = PREDICATE_REQUIREMENT.get(item["predicate"])
                if req:
                    observed.add(req)
                    support.append(item["evidence_id"])
        row["supporting_evidence_ids"] = list(dict.fromkeys(support))
        row["unresolved_requirements"] = [x for x in row["required_facts"] if x not in observed]
        updated.append(row)
    return updated


def hypothesis_for_site(hypotheses, site_id):
    return next((x for x in hypotheses if site_id in x["candidate_call_site_ids"]), None)
