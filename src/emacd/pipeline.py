"""Freeze one full V5.2 acquisition before final evidence presentation."""
from copy import deepcopy
from .incremental import IncrementalAdaptiveInvestigation
from .orchestrator import Investigation
from .ledger import save,file_hash
from .evidence_verifier import verify_evidence
from .context import project

class CapturePacket:
 def __init__(self):self.packet=None
 def call(self,stage,system,packet,validate,**kwargs):
  self.packet=deepcopy(packet);return None

class FreezeInvestigation(IncrementalAdaptiveInvestigation):
 def finalize(self,audit):
  self.final_audit=deepcopy(audit)
  return {"status":"EVIDENCE_FROZEN"}
 def packets(self):
  original=self.llm;capture=CapturePacket();self.llm=capture
  try:unavailable=Investigation.finalize(self,self.final_audit)
  finally:self.llm=original
  if capture.packet is None:return None,unavailable
  compact=capture.packet;context=deepcopy(compact)
  for fact in context["facts"]:
   value=project(self.ledger.evidence[fact["id"]])
   if value:fact["context"]=value
  if without_context(context)!=compact:raise ValueError("CONTEXT_PROJECTION_CHANGED_BASE_FACTS")
  return {"compact":compact,"context":context},None

def without_context(packet):
 result=deepcopy(packet)
 for fact in result["facts"]:fact.pop("context",None)
 return result

def freeze(analyst,directory):
 directory.mkdir(parents=True,exist_ok=True)
 packets,unavailable=analyst.packets()
 state={k:deepcopy(getattr(analyst,k)) for k in ["revision","last_audit","hypotheses","observations","followup_error","audit_mode"]}
 state.update(index_status=analyst.index_meta["status"],audit=analyst.final_audit,candidate_coverage=analyst.coverage_snapshot())
 save(directory/"state.json",state);save(directory/"evidence.json",analyst.ledger.evidence)
 for name in ["compact","context"]:save(directory/(name+"_packet.json"),packets[name] if packets else None)
 files=["state.json","evidence.json","compact_packet.json","context_packet.json"]
 metadata={"apk_sha256":analyst.sha,"files":{name:file_hash(directory/name) for name in files},"unavailable":unavailable,"acquisition_log":str(analyst.ledger.root),"analysis_metrics":analyst.ledger.metrics()}
 save(directory/"freeze.json",metadata)
 return metadata

def verify_frozen(directory,sha):
 from .ledger import read
 metadata=read(directory/"freeze.json")
 if metadata["apk_sha256"]!=sha:raise ValueError("FROZEN_APK_MISMATCH")
 for name,expected in metadata["files"].items():
  if file_hash(directory/name)!=expected:raise ValueError("FROZEN_FILE_CHANGED")
 if metadata["unavailable"] is None:
  evidence=read(directory/"evidence.json")
  packets={name:read(directory/(name+"_packet.json")) for name in ["context","compact"]}
  if without_context(packets["context"])!=packets["compact"]:raise ValueError("FROZEN_PROJECTION_CHANGED")
  ids={f["id"] for f in packets["compact"]["facts"]}
  if not all(i in evidence and verify_evidence(evidence[i],sha) for i in ids):raise ValueError("FROZEN_SOURCE_ARTIFACT_CHANGED")
 return metadata
