"""Public command-line interface."""
from argparse import ArgumentParser,BooleanOptionalAction
from pathlib import Path
from collections import defaultdict
import json
from .config import load
from .ledger import file_hash,save,read
from .experiments import run_experiment,validate_manifest
from .metrics import summarize

def build_manifest(root,output,dataset=None):
 root=Path(root).resolve();items={};labels=defaultdict(set)
 for p in sorted(root.rglob("*.apk")):
  if p.is_symlink() or not p.is_file():continue
  rel=p.relative_to(root);groups=set(rel.parts[:-1])&{"malware","benign"}
  label=next(iter(groups)) if len(groups)==1 else None
  if len(groups)>1:raise ValueError("Conflicting label directories")
  digest=file_hash(p);labels[digest].add(label)
  items.setdefault(digest,{"case_id":digest[:20],"sha256":digest,"apk":rel.as_posix(),"label":label,"dataset":dataset,"bytes":p.stat().st_size})
 if any(len(v)>1 for v in labels.values()):raise ValueError("Conflicting labels for identical APK content")
 manifest={"schema_version":1,"dataset":dataset,"cases":[items[k] for k in sorted(items)]}
 validate_manifest(manifest)
 output=Path(output)
 if output.exists() and read(output)!=manifest:raise FileExistsError("Manifest exists with different contents")
 save(output,manifest);return manifest

def main():
 parser=ArgumentParser(description="Evidence-driven collaborative Android malware analysis")
 sub=parser.add_subparsers(dest="command",required=True)
 f=sub.add_parser("freeze",help="Create a SHA-256-verified APK manifest")
 f.add_argument("--apk-root",type=Path,required=True);f.add_argument("--output",type=Path,required=True);f.add_argument("--dataset-name")
 r=sub.add_parser("run",help="Run the final incremental method")
 r.add_argument("--manifest",type=Path,required=True);r.add_argument("--apk-root",type=Path,required=True);r.add_argument("--output",type=Path,required=True)
 r.add_argument("--config",type=Path);r.add_argument("--tools",type=Path);r.add_argument("--java");r.add_argument("--model");r.add_argument("--base-url")
 r.add_argument("--workers",type=int);r.add_argument("--tool-workers",type=int);r.add_argument("--remote-web",action=BooleanOptionalAction,default=None)
 r.add_argument("--packet",choices=["context","compact","paired"],default="context");r.add_argument("--resume",action="store_true")
 s=sub.add_parser("summarize",help="Rebuild statistics from saved case results")
 s.add_argument("--run",type=Path,required=True)
 args=parser.parse_args()
 if args.command=="freeze":
  m=build_manifest(args.apk_root,args.output,args.dataset_name);print(json.dumps({"cases":len(m["cases"]),"manifest":str(args.output)}));return
 if args.command=="summarize":
  protocol=read(args.run/"protocol.json");summary=summarize(args.run,read(args.run/"manifest.json"),protocol["packets"]);print(json.dumps(summary,indent=2));return
 cfg=load(args.config)
 for value,key in [(args.model,"model"),(args.base_url,"base_url")]:
  if value is not None:cfg[key]=value
 if args.tools is not None:cfg["tools"]["root"]=str(args.tools.resolve())
 else:cfg["tools"]["root"]=str(Path(cfg["tools"]["root"]).resolve())
 if args.java is not None:cfg["tools"]["java"]=args.java
 if args.remote_web is not None:cfg["remote_web"]["enabled"]=args.remote_web
 for key,value in [("workers",args.workers),("tool_workers",args.tool_workers)]:
  if value is not None:
   if value<1:parser.error(key+" must be positive")
   cfg["execution"][key]=value
 packets=("context","compact") if args.packet=="paired" else (args.packet,)
 result=run_experiment(args.manifest,args.apk_root,args.output,cfg,packets,args.resume)
 print(json.dumps(result,indent=2))
