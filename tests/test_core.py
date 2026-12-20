import unittest,tempfile,json
from pathlib import Path
from copy import deepcopy
from unittest.mock import patch
from emacd.cli import build_manifest
from emacd.config import load,DEFAULTS
from emacd.experiments import validate_manifest,verified_apk
from emacd.ledger import Ledger,file_hash,save
from emacd.evidence_verifier import verify_evidence
from emacd.incremental import IncrementalAdaptiveInvestigation,semantic_units
from emacd.pipeline import FreezeInvestigation,without_context
from emacd.metrics import classification

class CoreTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
 def test_manifest_uses_relative_paths_and_offline_labels(self):
  p=self.root/"apks/benign/a.apk";p.parent.mkdir(parents=True);p.write_bytes(b"fixture")
  m=build_manifest(self.root/"apks",self.root/"manifest.json","fixture")
  self.assertEqual(m["cases"][0]["apk"],"benign/a.apk");self.assertEqual(m["cases"][0]["label"],"benign")
  self.assertEqual(verified_apk(self.root/"apks",m["cases"][0]),p.resolve())
 def test_conflicting_duplicate_labels_are_rejected(self):
  for label in ["benign","malware"]:
   p=self.root/"apks"/label/"a.apk";p.parent.mkdir(parents=True);p.write_bytes(b"same content")
  with self.assertRaisesRegex(ValueError,"Conflicting labels"):build_manifest(self.root/"apks",self.root/"m.json")
 def test_path_escape_is_rejected(self):
  p=self.root/"outside.apk";p.write_bytes(b"x");r=self.root/"apks";r.mkdir()
  with self.assertRaisesRegex(ValueError,"APK_OUTSIDE"):verified_apk(r,{"apk":"../outside.apk","sha256":file_hash(p)})
 def test_config_is_copied_and_unknown_keys_fail(self):
  c=load();c["analysis"]["budget_units"]=1;self.assertEqual(DEFAULTS["analysis"]["budget_units"],20)
  p=self.root/"config.json";p.write_text('{"api_key":"not-supported"}')
  with self.assertRaisesRegex(ValueError,"Unknown configuration"):load(p)
 def test_artifact_tampering_invalidates_evidence(self):
  sha="a"*64;p=self.root/"artifact.json";save(p,{"profile":{"permissions":["permission.EXAMPLE"]}})
  ledger=Ledger(self.root/"logs")
  meta={"status":"SUCCESS","artifact":str(p),"artifact_sha256":file_hash(p),"tool":"index","scope":{"apk_sha256":sha,"operation":"index"},"config_id":"fixture"}
  eid=ledger.add(meta,"MANIFEST_PROFILE",fact={"permissions":["permission.EXAMPLE"]})
  self.assertTrue(verify_evidence(ledger.evidence[eid],sha))
  save(p,{"profile":{"permissions":[]}})
  self.assertFalse(verify_evidence(ledger.evidence[eid],sha))
 def test_same_context_nodes_have_same_semantic_units(self):
  a={"predicate":"METHOD_CONTEXT","fact":{"caller":"C.m","nodes":[{"ordinal":1,"statement":"return"}]}}
  b=deepcopy(a);b["evidence_id"]="different"
  self.assertEqual(semantic_units(a),semantic_units(b))
  a["predicate"]="INVOKE_STATEMENT";self.assertEqual(semantic_units(a),set())
 def progress(self,before_status,after_status,remove=False):
  o=object.__new__(IncrementalAdaptiveInvestigation);o.ledger=Ledger(self.root/"progress");o.stagnant_rounds=0;o.stagnant_questions=set();o.stagnant_details={};o.progress_records=[];o.last_outcome=None
  gap={"id":"g","critical":True,"disposition":"ACTIONABLE","status":before_status,"requirement_id":"METHOD_CONTEXT","gap_type":"CONTEXT_GAP","support_ids":[]}
  before={"ledger_revision":1,"gap_snapshot":[gap],"semantic_supports":{},"evidence_facts":[]}
  after={"ledger_revision":2,"gap_snapshot":[] if remove else [{**gap,"status":after_status}],"semantic_supports":{},"evidence_facts":[]}
  task={"task_id":"t","question_signature":"q","tool":"get_method_context","site_id":"s","value_plan":{}}
  return o.assess_progress(before,after,task)
 def test_missing_to_partial_is_progress(self):self.assertTrue(self.progress("MISSING","PARTIAL"))
 def test_gap_removal_is_not_progress(self):self.assertFalse(self.progress("MISSING","MISSING",True))
 def test_context_projection_preserves_base_packet(self):
  o=object.__new__(FreezeInvestigation);o.llm=None;o.final_audit=None
  o.ledger=Ledger(self.root/"packet");o.ledger.evidence={"e":{"predicate":"INVOKE_STATEMENT","fact":{"caller":"C.m","statement":"invoke"}}}
  def capture(self,audit):self.llm.call("tier3_final","prompt",{"facts":[{"id":"e"}]},None);return None
  with patch("emacd.pipeline.Investigation.finalize",capture):packets,_=o.packets()
  self.assertEqual(without_context(packets["context"]),packets["compact"])
  self.assertIn("context",packets["context"]["facts"][0])
 def test_invalid_malicious_decisions_reduce_recall(self):
  rs=[{"status":"COMPLETE","decision":"MALICIOUS","label":"malware"},{"status":"COMPLETE","decision":"BENIGN","label":"benign"},{"status":"MODEL_FAILURE","label":"malware"}]
  p=classification(rs,3)
  self.assertEqual(p["valid"],2);self.assertEqual(p["invalid_malware"],1);self.assertEqual(p["recall_processed"],0.5);self.assertAlmostEqual(p["accuracy_planned"],2/3)
if __name__=="__main__":unittest.main(verbosity=2)
