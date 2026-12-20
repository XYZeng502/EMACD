"""Configurable dataset execution using the final incremental controller."""
from pathlib import Path
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor,as_completed
from threading import Lock,BoundedSemaphore
from datetime import datetime,timezone
from time import monotonic,sleep
from urllib.parse import urlsplit
from urllib.error import HTTPError
import json,os,sys,platform
from .android import Android
from .ledger import Ledger,read,save,file_hash,fingerprint
from .streaming import StreamingLLM
from .orchestrator import Investigation
from .remote_web import DEFAULTS as WEB_DEFAULTS
from .pipeline import FreezeInvestigation,freeze,verify_frozen
from .metrics import merge_cost,summarize

def now():return datetime.now(timezone.utc).isoformat()
def new_attempt(root):
 root.mkdir(parents=True,exist_ok=True)
 for i in range(1,10000):
  p=root/f"attempt-{i:03d}"
  try:p.mkdir();return p
  except FileExistsError:continue
 raise RuntimeError("Attempt index exhausted")
def verified_apk(root,case):
 root=Path(root).resolve();path=(root/case["apk"]).resolve()
 if not path.is_relative_to(root) or not path.is_file() or path.suffix.lower()!=".apk":raise ValueError("APK_OUTSIDE_INPUT_ROOT")
 if file_hash(path)!=case["sha256"]:raise ValueError("APK_HASH_CHANGED")
 return path
def validate_manifest(manifest):
 cases=manifest.get("cases")
 if not isinstance(cases,list) or not cases:raise ValueError("Manifest must contain non-empty cases")
 ids=set();hashes=set()
 for c in cases:
  if len(c.get("sha256",""))!=64 or any(k not in "0123456789abcdef" for k in c["sha256"]):raise ValueError("Invalid APK SHA-256")
  if not c.get("case_id") or Path(c["case_id"]).name!=c["case_id"] or c["case_id"] in {".",".."}:raise ValueError("Invalid case ID")
  if c["case_id"] in ids or c["sha256"] in hashes:raise ValueError("Duplicate case ID or APK hash")
  if c.get("label") not in {None,"benign","malware"}:raise ValueError("Invalid offline label")
  ids.add(c["case_id"]);hashes.add(c["sha256"])
 return cases
class ProviderGate:
 def __init__(self):self.lock=Lock();self.until=0;self.level=0
 def wait(self):
  with self.lock:delay=max(0,self.until-monotonic())
  if delay:sleep(delay)
 def limited(self,value=0):
  with self.lock:
   self.level=min(6,self.level+1);self.until=max(self.until,monotonic()+min(120,max(3,2**self.level,value)))
class Client(StreamingLLM):
 def __init__(self,*a,gate=None,**kw):super().__init__(*a,**kw);self.gate=gate
 def request(self,params):
  self.gate.wait()
  try:return super().request(params)
  except HTTPError as e:
   if e.code==429:
    try:value=float(e.headers.get("Retry-After","0"))
    except (ValueError,TypeError):value=0
    self.gate.limited(value)
   raise
class SharedEngine:
 def __init__(self,base,workers):self.base=base;self.gate=BoundedSemaphore(workers)
 def __getattr__(self,name):return getattr(self.base,name)
 def execute(self,*a,**kw):
  with self.gate:return self.base.execute(*a,**kw)
class PacketClient:
 def __init__(self,client,packet):self.client=client;self.packet=packet
 def call(self,stage,system,packet,validate,**kwargs):
  if {f["id"] for f in packet["facts"]}!={f["id"] for f in self.packet["facts"]}:raise ValueError("FINAL_FACT_SET_CHANGED")
  return self.client.call(stage,system,self.packet,validate,**kwargs)
def make_client(ledger,cfg,gate):
 return Client(ledger,cfg["model"],timeout=cfg["execution"]["llm_timeout"],retries=cfg["execution"]["llm_retries"],gate=gate)
def collect(case,apk,case_dir,cfg,engine,gate):
 frozen=case_dir/"frozen"
 if (frozen/"freeze.json").exists():return verify_frozen(frozen,case["sha256"])
 ledger=Ledger(new_attempt(case_dir/"evidence"))
 web=None
 if cfg["remote_web"]["enabled"]:
  web={**WEB_DEFAULTS,**{k:v for k,v in cfg["remote_web"].items() if k!="enabled" and v is not None}}
 analyst=FreezeInvestigation(engine,ledger,make_client(ledger,cfg,gate),apk,case["sha256"],"directed",20,10,
  agent_tiers=True,adaptive_config=cfg["analysis"],cache_namespace="emacd-v52",max_actions=20,
  audit_mode="compact",audit_max_bytes=cfg["audit"]["max_bytes"],audit_max_tasks=cfg["audit"]["max_tasks"],remote_web_config=web)
 analyst.run()
 return freeze(analyst,frozen)
def judge(case,case_dir,arm,cfg,gate,metadata):
 root=case_dir/arm;root.mkdir(parents=True,exist_ok=True);saved=root/"result.json"
 if saved.exists() and read(saved).get("status")=="COMPLETE":return read(saved)
 frozen=case_dir/"frozen";verify_frozen(frozen,case["sha256"])
 state=read(frozen/"state.json");evidence=read(frozen/"evidence.json");packet=read(frozen/(arm+"_packet.json"))
 prior=sorted((root/"attempts").glob("attempt-*/result.json"))
 for p in prior:
  if read(p).get("status")=="COMPLETE":save(saved,read(p));return read(p)
 for _ in range(len(prior),cfg["execution"]["final_passes"]):
  ledger=Ledger(new_attempt(root/"attempts"));ledger.evidence=evidence
  if metadata["unavailable"] is not None:report=metadata["unavailable"]
  else:
   analyst=Investigation(None,ledger,PacketClient(make_client(ledger,cfg,gate),packet),None,case["sha256"],"directed",0,0,audit_mode="compact")
   for k in ["revision","last_audit","hypotheses","observations","followup_error","audit_mode"]:setattr(analyst,k,state[k])
   analyst.index_meta={"status":state["index_status"]};analyst.frozen_candidate_coverage=state["candidate_coverage"]
   with ledger.stage("tier3_final"):report=analyst.finalize(state["audit"])
  success=report.get("decision") in {"MALICIOUS","BENIGN"} and report.get("status") not in {"MODEL_FAILURE","VERDICT_REJECTED","INDEX_FAILURE"}
  metrics=ledger.metrics();save(ledger.root/"metrics.json",metrics)
  costs=[read(p.parent/"metrics.json") for p in sorted((root/"attempts").glob("attempt-*/result.json")) if (p.parent/"metrics.json").exists()]
  costs.append(metrics)
  row={**report,"status":"COMPLETE" if success else report.get("status","MODEL_FAILURE"),"case_id":case["case_id"],"sha256":case["sha256"],"label":case.get("label"),"packet":arm,"attempt_log":str(ledger.root),"recorded_at":now(),"pipeline_metrics":merge_cost([metadata["analysis_metrics"],*costs]),"frozen_file_hashes":metadata["files"]}
  if case.get("label"):row["correct"]=report.get("decision")==("MALICIOUS" if case["label"]=="malware" else "BENIGN")
  if not success:row.pop("decision",None)
  save(ledger.root/"result.json",row);save(saved,row)
  if success or metadata["unavailable"] is not None:return row
 if saved.exists():return read(saved)
 raise RuntimeError("Final attempts exhausted without a result record")
def physical_cost(output):
 metrics=[]
 for case in (output/"cases").iterdir():
  f=case/"frozen/freeze.json"
  if f.exists():metrics.append(read(f)["analysis_metrics"])
  for p in case.glob("*/attempts/attempt-*/metrics.json"):metrics.append(read(p))
 return merge_cost(metrics)
def run_experiment(manifest_path,apk_root,output,cfg,packets=("context",),resume=False):
 manifest=read(manifest_path);cases=validate_manifest(manifest);output=Path(output).resolve();apk_root=Path(apk_root).resolve()
 if not os.getenv("EMACD_LLM_API_KEY"):raise ValueError("Set EMACD_LLM_API_KEY")
 parsed=urlsplit(cfg["base_url"])
 if parsed.scheme not in {"http","https"} or not parsed.netloc or parsed.username or parsed.password or parsed.query:raise ValueError("Use an API base URL without embedded credentials")
 os.environ["EMACD_LLM_BASE_URL"]=cfg["base_url"]
 if cfg["remote_web"]["enabled"]:
  from importlib.util import find_spec
  if find_spec("playwright") is None:raise ImportError("Install the web extra or disable remote_web.enabled")
 output.mkdir(parents=True,exist_ok=True)
 source=Path(__file__).parent
 protocol={"framework":"V5.2","model":cfg["model"],"config":cfg,"packets":list(packets),"manifest_sha256":file_hash(manifest_path),"source_sha256":{p.name:file_hash(p) for p in source.glob("*.py")},"java_worker_sha256":file_hash(source/"java/MardWorker.java"),"python_version":platform.python_version(),"label_usage":"offline evaluation only","temperature":0.1,"seed":None,"per_apk_acquisition":"shared frozen state for context and compact"}
 proto=output/"protocol.json"
 if proto.exists():
  if not resume:raise FileExistsError("Use --resume for an existing experiment")
  if read(proto)!=protocol:raise ValueError("Resume configuration or source changed")
 else:save(proto,protocol);save(output/"manifest.json",manifest)
 gate=ProviderGate()
 if not resume:
  probe=Ledger(output/"preflight");client=make_client(probe,cfg,gate)
  reply=client.call("preflight",'Return only {"ok":true}.',{"purpose":"API and exact model verification"},lambda v:v if v.get("ok") is True else (_ for _ in ()).throw(ValueError("Invalid probe")),completion_tokens=2048)
  save(output/"preflight/metrics.json",probe.metrics())
  if reply is None:raise RuntimeError("API preflight failed; inspect preflight events")
 tools=cfg["tools"]
 native=Android(tools["root"],output/"runtime",tools["java"],tools["heap"],tools["timeouts"])
 engine=SharedEngine(native,cfg["execution"]["tool_workers"])
 save(output/"tool_configuration.json",{"config_id":native.config_id,"analysis_jar_sha256":file_hash(native.jar),"android_jar_sha256":file_hash(native.platform),"source_sink_rules_sha256":file_hash(native.rules)})
 errors={};start=monotonic();lock=Lock()
 def persist():
  info=summarize(output,manifest,packets);save(output/"physical_cost.json",physical_cost(output))
  save(output/"progress.json",{"status":"RUNNING","processed":{a:info[a]["performance"]["processed"] for a in packets},"valid":{a:info[a]["performance"]["valid"] for a in packets},"planned_per_packet":len(cases),"case_errors":errors,"updated_at":now()})
 def one(case):
  apk=verified_apk(apk_root,case);folder=output/"cases"/case["case_id"];folder.mkdir(parents=True,exist_ok=True)
  frozen=collect(case,apk,folder,cfg,engine,gate)
  order=list(packets)
  if len(order)==2 and int(case["sha256"][-1],16)%2:order.reverse()
  for arm in order:
   result=judge(case,folder,arm,cfg,gate,frozen)
   print(json.dumps({"case_id":case["case_id"],"packet":arm,"status":result["status"],"decision":result.get("decision")}),flush=True)
 with ThreadPoolExecutor(max_workers=cfg["execution"]["workers"]) as pool:
  futures={pool.submit(one,c):c for c in cases}
  for f in as_completed(futures):
   c=futures[f]
   try:f.result()
   except Exception as e:
    errors[c["case_id"]]={"error_type":type(e).__name__,"message":str(e)}
    save(output/"cases"/c["case_id"]/"error.json",errors[c["case_id"]])
   with lock:persist()
 persist()
 progress=read(output/"progress.json")
 progress["status"]="COMPLETE" if not errors and all(n==len(cases) for n in progress["valid"].values()) else "FINISHED_WITH_ERRORS"
 progress["batch_wall_seconds"]=monotonic()-start;progress["completed_at"]=now()
 save(output/"progress.json",progress);save(output/"completion.json",progress)
 return progress
