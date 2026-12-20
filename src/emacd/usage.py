"""Provider-reported usage normalization; missing fields are never fabricated."""
def count(value):
    return value if type(value) is int and value>=0 else None

def first(*values):
    return next((n for v in values if (n:=count(v)) is not None),None)

def mapping(value):
    return value if isinstance(value,dict) else {}

def normalized_usage(raw):
    raw=raw if isinstance(raw,dict) else {}
    result=dict(raw)
    inp=first(raw.get("prompt_tokens"),raw.get("input_tokens"))
    out=first(raw.get("completion_tokens"),raw.get("output_tokens"))
    details=mapping(raw.get("completion_tokens_details")) or mapping(raw.get("output_tokens_details"))
    prompt_details=mapping(raw.get("prompt_tokens_details")) or mapping(raw.get("input_tokens_details"))
    reasoning=first(details.get("reasoning_tokens"),raw.get("reasoning_tokens"))
    cached=first(prompt_details.get("cached_tokens"),raw.get("cache_read_input_tokens"))
    if inp is not None:result["prompt_tokens"]=inp
    if out is not None:result["completion_tokens"]=out
    if reasoning is not None:result["completion_tokens_details"]={**details,"reasoning_tokens":reasoning}
    if cached is not None:result["prompt_tokens_details"]={**prompt_details,"cached_tokens":cached}
    return result

def usage_fields(raw):
    u=normalized_usage(raw)
    inp=count(u.get("prompt_tokens"));out=count(u.get("completion_tokens"))
    status="COMPLETE" if inp is not None and out is not None else "PARTIAL" if inp is not None or out is not None else "MISSING"
    return {"input_tokens":inp,"output_tokens":out,"total_tokens":count(u.get("total_tokens")),
            "reasoning_tokens":count(mapping(u.get("completion_tokens_details")).get("reasoning_tokens")),
            "cached_input_tokens":count(mapping(u.get("prompt_tokens_details")).get("cached_tokens")),
            "usage_status":status}

def format_token_pair(cost):
    calls=cost.get("llm_calls",0);common=cost.get("llm_usage_missing_calls",0)
    values=[]
    for direction in ("input","output"):
        known=cost.get(direction+"_tokens",0)
        missing=cost.get("llm_"+direction+"_usage_missing_calls",common)
        if calls and missing>=calls and not known:label="not recorded"
        elif missing:label=f"≥{known:,}"
        else:label=f"{known:,}"
        values.append(label)
    return " / ".join(values)
