"""Portable settings for the core experiment."""
from copy import deepcopy
from pathlib import Path
import json,os
from .adaptive import DEFAULTS as ANALYSIS
DEFAULTS={
 "model":"MiniMax-M3","base_url":"https://api.minimax.chat/v1",
 "analysis":deepcopy(ANALYSIS),
 "audit":{"max_bytes":12288,"max_tasks":8},
 "execution":{"workers":16,"tool_workers":8,"llm_timeout":100,"llm_retries":1,"final_passes":3},
 "tools":{"root":"external/tools","java":None,"heap":"2g","timeouts":{"index":65,"graph":65,"flow":95,"slice":45,"context":45}},
 "remote_web":{"enabled":True,"browser_executable_path":None}
}
def merge(base,update):
 result=deepcopy(base)
 for key,value in update.items():
  if key not in base:raise ValueError("Unknown configuration field: "+key)
  if isinstance(base[key],dict):
   if not isinstance(value,dict):raise ValueError("Expected configuration object: "+key)
   result[key]=merge(base[key],value)
  else:result[key]=value
 return result
def load(path=None):
 cfg=merge(DEFAULTS,json.loads(Path(path).read_text(encoding="utf-8"))) if path else deepcopy(DEFAULTS)
 cfg["model"]=os.getenv("EMACD_LLM_MODEL") or cfg["model"]
 cfg["base_url"]=os.getenv("EMACD_LLM_BASE_URL") or cfg["base_url"]
 for section in ["analysis","audit","execution"]:
  for key,value in cfg[section].items():
   if type(value) is not int or value<1:raise ValueError("Expected a positive integer: "+section+"."+key)
 return cfg
