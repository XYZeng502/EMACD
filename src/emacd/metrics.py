"""Classification and recorded-cost summaries without hidden failure filtering."""
from pathlib import Path
from collections import defaultdict
import json
from .ledger import save
def classification(records,planned):
 counts={k:0 for k in ["TP","TN","FP","FN","invalid_malware","invalid_benign","unlabelled","supported"]}
 for r in records:
  label=r.get("label");d=r.get("decision")
  good=r.get("status")=="COMPLETE" and d in {"MALICIOUS","BENIGN"}
  if good and r.get("verdict_grounding")=="SUPPORTED":counts["supported"]+=1
  if label not in {"malware","benign"}:counts["unlabelled"]+=1;continue
  mal=label=="malware"
  if not good:counts["invalid_malware" if mal else "invalid_benign"]+=1;continue
  counts["TP" if mal and d=="MALICIOUS" else "FN" if mal else "FP" if d=="MALICIOUS" else "TN"]+=1
 labelled=sum(counts[k] for k in ["TP","TN","FP","FN","invalid_malware","invalid_benign"])
 pden=counts["TP"]+counts["FP"];rden=counts["TP"]+counts["FN"]+counts["invalid_malware"]
 precision=counts["TP"]/pden if pden else 0;recall=counts["TP"]/rden if rden else 0
 valid=sum(r.get("status")=="COMPLETE" and r.get("decision") in {"MALICIOUS","BENIGN"} for r in records)
 return {**counts,"processed":len(records),"planned":planned,"valid":valid,"invalid":len(records)-valid,"labelled_processed":labelled,"correct":counts["TP"]+counts["TN"],"accuracy_planned":(counts["TP"]+counts["TN"])/planned if planned and not counts["unlabelled"] else None,"precision":precision if labelled else None,"recall_processed":recall if labelled else None,"f1_processed":2*precision*recall/(precision+recall) if precision+recall else 0 if labelled else None}
def merge_cost(metrics):
 total=defaultdict(int);stages=defaultdict(lambda:defaultdict(int))
 for value in metrics:
  for key,n in value.get("total",{}).items():
   if isinstance(n,(int,float)):total[key]+=n
  for name,fields in value.get("stages",{}).items():
   for key,n in fields.items():
    if isinstance(n,(int,float)):stages[name][key]+=n
 return {"total":dict(total),"stages":{k:dict(v) for k,v in stages.items()}}
def summarize(output,manifest,packets):
 output=Path(output);result={};lines=["# Experiment report","","Metrics for an unfinished run are provisional. Invalid decisions are retained.","","| Packet | Correct / valid / processed / planned | Accuracy | Precision | Recall | F1 | TP/TN/FP/FN |","|---|---|---|---|---|---|---|"]
 for arm in packets:
  rs=[]
  for p in (output/"cases").glob("*/"+arm+"/result.json"):rs.append(json.loads(p.read_text(encoding="utf-8")))
  perf=classification(rs,len(manifest["cases"]));cost=merge_cost([r["pipeline_metrics"] for r in rs]);result[arm]={"performance":perf,"recorded_cost":cost}
  def fmt(x):return f"{x:.2%}" if x is not None else "not available"
  lines.append(f"| {arm} | {perf['correct']} / {perf['valid']} / {perf['processed']} / {perf['planned']} | {fmt(perf['accuracy_planned'])} | {fmt(perf['precision'])} | {fmt(perf['recall_processed'])} | {fmt(perf['f1_processed'])} | {perf['TP']}/{perf['TN']}/{perf['FP']}/{perf['FN']} |")
 lines+=["","Reported usage is the sum of provider-reported tokens. Missing usage remains unknown. Pipeline costs include acquisition once per packet configuration. Paired configurations share acquisition, so their logical costs must not be summed as physical expenditure.","","Per-stage token use, requests, retries, failures, cache hits and time are available in summary.json and raw events.jsonl files."]
 save(output/"summary.json",result);(output/"report.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
 return result
