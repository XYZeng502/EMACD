"""Usage-aware OpenAI-compatible SSE transport with complete raw-frame telemetry."""
from copy import deepcopy
from datetime import datetime,timezone
from time import monotonic
from uuid import uuid4
from urllib.request import Request,urlopen
import json

from .llm import LLM
from .usage import normalized_usage,usage_fields

TRANSPORT_VERSION="stream-usage-v1-20261123"

def merge_usage(previous,current):
    result=deepcopy(previous)
    if not isinstance(current,dict):return result
    for key,value in current.items():
        if value is None:continue
        if isinstance(value,dict):result[key]=merge_usage(result.get(key) if isinstance(result.get(key),dict) else {},value)
        else:result[key]=value
    return result

def stream_reply(response,deadline,on_line=None,on_frame=None,on_progress=None):
    content_type=response.headers.get("Content-Type","").split(";",1)[0].strip().lower()
    model=None;finish=None;usage={};content=[];reasoning=[];done=False;provider_error={};reply_id=None
    def snapshot():
        raw={"model":model,"usage":normalized_usage(usage),"choices":[{"index":0,
            "finish_reason":finish,"message":{"role":"assistant","content":"".join(content)}}]}
        if reasoning:raw["choices"][0]["message"]["reasoning_content"]="".join(reasoning)
        if reply_id:raw["id"]=reply_id
        raw.update(provider_error)
        raw["_stream_metadata"]={"done_received":done}
        return raw
    def consume(data):
        nonlocal model,finish,usage,done,reply_id
        if not data:return
        if data=="[DONE]":done=True;return
        frame=json.loads(data)
        if not isinstance(frame,dict):raise ValueError("INVALID_STREAM_FRAME")
        if on_frame:on_frame(frame)
        if frame.get("id"):reply_id=frame["id"]
        incoming=frame.get("model")
        if incoming:
            if model is not None and incoming!=model:raise ValueError("MODEL_MISMATCH")
            model=incoming
        usage=merge_usage(usage,frame.get("usage"))
        for key in ("base_resp","error"):
            if frame.get(key):provider_error[key]=frame[key]
        for choice in frame.get("choices") or ():
            if choice.get("index",0)!=0:continue
            delta=choice.get("delta") or choice.get("message") or {}
            if isinstance(delta.get("content"),str):content.append(delta["content"])
            if isinstance(delta.get("reasoning_content"),str):reasoning.append(delta["reasoning_content"])
            if choice.get("finish_reason") is not None:finish=choice["finish_reason"]
        if on_progress:on_progress(snapshot())
    try:
        if content_type=="application/json":
            raw=json.load(response)
            if on_frame:on_frame(raw)
            if on_progress:on_progress(raw)
            return raw
        if content_type!="text/event-stream":raise ValueError("UNEXPECTED_STREAM_CONTENT_TYPE")
        pending=[]
        for line in response:
            if on_line:on_line(line)
            if monotonic()>deadline:raise TimeoutError("Streaming recovery deadline reached")
            line=line.decode("utf-8") if isinstance(line,bytes) else line
            line=line.rstrip("\r\n")
            if not line:
                if pending:consume("\n".join(pending));pending=[]
                if done:break
                continue
            if line.startswith("data:"):
                value=line[5:].lstrip()
                # Tolerate endpoints sending independent JSON data lines without blank delimiters.
                if pending:
                    prior="\n".join(pending)
                    try:
                        if prior!="[DONE]":json.loads(prior)
                    except json.JSONDecodeError:pass
                    else:consume(prior);pending=[]
                if done:break
                pending.append(value)
        if pending and not done:consume("\n".join(pending))
        raw=snapshot()
        if not finish and not provider_error:raise ValueError("INCOMPLETE_RESPONSE")
        return raw
    except Exception as exc:
        # Completed usage frames still count even when later network or parsing steps fail.
        if getattr(exc,"partial_response",None) is None:exc.partial_response=snapshot()
        if on_progress:on_progress(exc.partial_response)
        raise

class StreamingLLM(LLM):
    def call(self,stage,*args,**kwargs):
        self._stream_stage=stage
        return super().call(stage,*args,**kwargs)

    def request(self,params):
        stage=getattr(self,"_stream_stage","tier3_final")
        request_id=uuid4().hex
        wire={**params,"stream":True,"stream_options":{**(params.get("stream_options") or {}),"include_usage":True}}
        self.ledger.log("final_recovery_wire.jsonl",{"request":wire,"transport":"streaming",
            "transport_version":TRANSPORT_VERSION,"transport_request_id":request_id,
            "read_timeout_seconds":self.timeout,"overall_deadline_seconds":540})
        self.ledger.event("transport_start",stage,transport="streaming",
            transport_version=TRANSPORT_VERSION,transport_request_id=request_id,
            read_timeout_seconds=self.timeout,overall_deadline_seconds=540,usage_requested=True)
        partial={};lines=0;frames=0;error=None
        raw_path=self.ledger.root/"raw_sse_frames.jsonl"
        with raw_path.open("a",encoding="utf-8") as raw_file:
            def record(kind,value):
                raw_file.write(json.dumps({"timestamp":datetime.now(timezone.utc).isoformat(),
                    "stage":stage,"transport_request_id":request_id,"kind":kind,"data":value},
                    ensure_ascii=False)+"\n")
            def on_line(line):
                nonlocal lines
                lines+=1
                record("wire_line",line.decode("utf-8","replace") if isinstance(line,bytes) else line)
                if lines%32==0:raw_file.flush()
            def on_frame(frame):
                nonlocal frames
                frames+=1
                # Parsed frames preserve usage and allow provider-schema diagnosis after a failure.
                record("json_frame",frame)
                if frame.get("usage"):raw_file.flush()
            def on_progress(raw):
                nonlocal partial
                partial=raw
            try:
                req=Request(self.url,data=json.dumps(wire).encode(),headers={
                    "Authorization":"Bearer "+self.key,"Content-Type":"application/json","Accept":"text/event-stream"})
                with urlopen(req,timeout=self.timeout) as connection:
                    response=stream_reply(connection,monotonic()+540,on_line,on_frame,on_progress)
                partial=response
                return self.attach_metadata(response,request_id)
            except Exception as exc:
                error=type(exc).__name__
                partial=getattr(exc,"partial_response",partial)
                exc.partial_response=self.attach_metadata(partial,request_id)
                raise
            finally:
                fields=usage_fields(partial.get("usage"))
                reason=(None if fields["usage_status"]=="COMPLETE" else
                        "STREAM_INTERRUPTED_BEFORE_COMPLETE_USAGE" if error else
                        "STREAM_FINISHED_WITHOUT_USAGE" if fields["usage_status"]=="MISSING" else "PARTIAL_USAGE_FIELDS")
                self.ledger.log("stream_usage.jsonl",{"stage":stage,"transport_request_id":request_id,
                    "usage_requested":True,"raw_usage":partial.get("usage") or {},**fields,
                    "usage_missing_reason":reason,"transport_error":error,"wire_lines":lines,"json_frames":frames,
                    "raw_sse_file":str(raw_path)})
                self.ledger.event("transport_end",stage,transport="streaming",transport_request_id=request_id,
                    usage_available=fields["usage_status"]=="COMPLETE",usage_status=fields["usage_status"],
                    transport_error=error,usage_missing_reason=reason)
                raw_file.flush()

    def attach_metadata(self,response,request_id):
        raw=dict(response or {})
        fields=usage_fields(raw.get("usage"))
        raw["_transport"]={"version":TRANSPORT_VERSION,"request_id":request_id,"usage_requested":True,
            "usage_status":fields["usage_status"],
            "usage_missing_reason":None if fields["usage_status"]=="COMPLETE" else "STREAM_USAGE_NOT_COMPLETE"}
        return raw
