"""Bounded model calls with attempt-level telemetry and strict JSON contracts."""
import json
import hashlib
import os
import re
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from .usage import normalized_usage, usage_fields


_DEFAULT_COMPLETION_LIMIT = object()


def parse_json(text):
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.I)
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError("Expected JSON object")
    return obj


class LLM:
    def __init__(self, ledger, model, timeout=90, retries=2, transport=None):
        self.ledger = ledger
        self.model = model
        self.timeout = timeout
        self.retries = retries
        self.key = os.getenv("EMACD_LLM_API_KEY")
        self.url = (os.getenv("EMACD_LLM_BASE_URL")
                    or "https://api.minimax.chat/v1").rstrip("/") + "/chat/completions"
        self.transport = transport or self.request

    def request(self, payload):
        req = Request(self.url, data=json.dumps(payload).encode(), headers={
            "Authorization": f"Bearer {self.key}", "Content-Type": "application/json",
        })
        with urlopen(req, timeout=self.timeout) as response:
            return json.load(response)

    def call(self, stage, system, packet, validate, *, audit=None, recovery_packet=None,
             completion_tokens=_DEFAULT_COMPLETION_LIMIT):
        if not self.key:
            self.ledger.event("llm_operation", stage, status="ERROR", reason="NO_API_KEY", model=self.model)
            return None
        is_audit = audit is not None
        retries = int(recovery_packet is not None and recovery_packet != packet) if is_audit else self.retries
        if is_audit:
            if completion_tokens is _DEFAULT_COMPLETION_LIMIT:
                completion_tokens = None
            audit = {**audit, "completion_token_limit": completion_tokens}
        self.ledger.log("llm_packets.jsonl", {"stage": stage, "model": self.model, "system": system, "packet": packet,
                                             **(audit or {})})
        for attempt in range(1, retries + 2):
            if attempt > 1 and is_audit:
                packet = recovery_packet
            serialized = (json.dumps(packet, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                          if is_audit else json.dumps(packet, ensure_ascii=False))
            limit = (min(8192 * attempt, 16384) if completion_tokens is _DEFAULT_COMPLETION_LIMIT
                     else completion_tokens)
            details = ({**audit, "input_bytes": len(serialized.encode("utf-8")),
                        "packet_sha256": hashlib.sha256(serialized.encode("utf-8")).hexdigest(),
                        "packet_version": packet["packet_version"], "ledger_revision": packet["ledger_revision"],
                        "request_timeout_s": self.timeout, "reasoning_mode_requested": "provider_default"}
                       if is_audit else {})
            if attempt > 1 and is_audit:
                self.ledger.log("llm_packets.jsonl", {"stage": stage, "model": self.model, "system": system,
                                                     "packet": packet, **details})
            start = time.monotonic()
            self.ledger.event("llm_attempt_start", stage, attempt=attempt, model=self.model)
            usage = {}
            actual = None
            finish = None
            status = "ERROR"
            issue = None
            transient = True
            obj = None
            failure = None
            transport_meta = {}
            try:
                raw = self.transport({
                    "model": self.model, "temperature": 0.1,
                    **({"max_completion_tokens": limit} if limit is not None else {}),
                    "messages": [{"role": "system", "content": system},
                                 {"role": "user", "content": serialized}],
                    **({"reasoning_split": True} if self.model.lower().startswith("minimax") else {}),
                })
                self.ledger.log("llm_responses.jsonl", {"stage": stage, "attempt": attempt, "response": raw})
                usage = normalized_usage(raw.get("usage"))
                transport_meta = raw.get("_transport") or {}
                actual = raw.get("model")
                if raw.get("error") or (raw.get("base_resp") or {}).get("status_code", 0):
                    raise ValueError("PROVIDER_ERROR")
                choice = raw["choices"][0]
                finish = choice.get("finish_reason")
                if actual != self.model:
                    transient = False
                    raise ValueError("MODEL_MISMATCH")
                if finish not in ("stop", "end_turn"):
                    raise ValueError("TRUNCATED" if is_audit and finish == "length" else "INCOMPLETE_RESPONSE")
                obj = validate(parse_json(choice["message"]["content"]))
                status = "SUCCESS"
            except HTTPError as error:
                failure = error
                issue = f"HTTP_{error.code}"
                transient = error.code == 429 or error.code >= 500
                if is_audit and error.code in (400, 401, 403, 404, 422):
                    issue = "CONFIG_ERROR"
            except (URLError, OSError, TimeoutError) as error:
                failure = error
                issue = ("TIMEOUT" if isinstance(error, TimeoutError) or
                         isinstance(getattr(error, "reason", None), TimeoutError) else "PROVIDER_ERROR") if is_audit else type(error).__name__
            except Exception as error:
                failure = error
                issue = str(error) if str(error) in {"PROVIDER_ERROR", "MODEL_MISMATCH", "INCOMPLETE_RESPONSE", "TRUNCATED"} else (
                    "SCHEMA_ERROR" if is_audit else type(error).__name__)
                if is_audit and issue == "MODEL_MISMATCH":
                    issue = "CONFIG_ERROR"
            partial = getattr(failure, "partial_response", None)
            if isinstance(partial, dict):
                self.ledger.log("llm_partial_responses.jsonl", {"stage": stage, "attempt": attempt, "response": partial})
                usage = normalized_usage(partial.get("usage"))
                actual = partial.get("model", actual)
                choice = (partial.get("choices") or [{}])[0]
                finish = choice.get("finish_reason", finish)
                transport_meta = partial.get("_transport") or {}
            measured = usage_fields(usage)
            missing_reason = (None if measured["usage_status"] == "COMPLETE" else
                transport_meta.get("usage_missing_reason") or
                ("REQUEST_FAILED_WITHOUT_COMPLETE_USAGE" if status != "SUCCESS" else "RESPONSE_WITHOUT_COMPLETE_USAGE"))
            def count(value):
                return value if type(value) is int and value >= 0 else None
            event = self.ledger.event("llm_attempt", stage, attempt=attempt, status=status,
                              wall_seconds=time.monotonic() - start, issue=issue, finish_reason=finish,
                              validation_error_code=(str(failure) if issue=="SCHEMA_ERROR" and re.fullmatch(r"[A-Z_]{3,80}",str(failure))
                                  else "INVALID_JSON_OR_RESPONSE_SCHEMA" if issue=="SCHEMA_ERROR" else None),
                              model=self.model, actual_model=actual,
                              input_tokens=count(usage.get("prompt_tokens", usage.get("input_tokens"))),
                              output_tokens=count(usage.get("completion_tokens", usage.get("output_tokens"))),
                              reasoning_tokens=measured["reasoning_tokens"], total_tokens=measured["total_tokens"],
                               cached_input_tokens=measured["cached_input_tokens"], usage_status=measured["usage_status"],
                               usage_missing_reason=missing_reason,
                               transport_request_id=transport_meta.get("request_id"), **details)
            if is_audit:
                if issue=="SCHEMA_ERROR":
                    code=str(failure)
                    code=code if re.fullmatch(r"[A-Z_]{3,80}",code) else "INVALID_JSON_OR_RESPONSE_SCHEMA"
                    event["validation_error_code"]=code
                    self.ledger.log("audit_validation_errors.jsonl",{"stage":stage,"attempt":attempt,"code":code})
                    if recovery_packet is not None:
                        recovery_packet={**recovery_packet,"validation_feedback":{"error_code":code,
                            "instruction":"Correct the stated contract error; select only current shown ACTIONABLE tasks; predicate/gap constants may be omitted for controller binding."}}
                self.ledger.log("audit_attempts.jsonl", event)
            if status == "SUCCESS":
                self.ledger.log("llm_outputs.jsonl", {"stage": stage, "result": obj})
                self.ledger.event("llm_operation", stage, status=status, attempts=attempt)
                return obj
            if (not transient or attempt > retries or
                    is_audit and issue not in {"TIMEOUT", "TRUNCATED", "SCHEMA_ERROR"}):
                break
            time.sleep(min(attempt * 2, 5))
        self.ledger.event("llm_operation", stage, status="ERROR", attempts=attempt, reason=issue)
        return None
