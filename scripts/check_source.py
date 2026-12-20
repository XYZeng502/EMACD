"""Scan source candidates for local paths, credentials and CJK text."""
from pathlib import Path
import re,sys
root=Path(__file__).resolve().parents[1]
patterns={
 "CJK text":re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]"),
 "private absolute path":re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]|/(?:home|Users|mnt|data|tmp)/"),
 "private network address":re.compile(r"\b(?:192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+)\b"),
 "credential literal":re.compile(r"sk-[A-Za-z0-9_-]{20,}")
}
excluded={".git","__pycache__",".venv","build","dist","results",".pytest_cache"}
issues=[]
for p in root.rglob("*"):
 if not p.is_file() or any(x in excluded or x.endswith(".egg-info") for x in p.relative_to(root).parts):continue
 if p.suffix.lower() not in {".py",".java",".md",".json",".toml",".xml",".example",".yml",".yaml",".txt"}:continue
 try:text=p.read_text(encoding="utf-8")
 except UnicodeDecodeError:issues.append((str(p.relative_to(root)),"non-UTF-8 text"));continue
 for label,pattern in patterns.items():
  if pattern.search(text):issues.append((str(p.relative_to(root)),label))
for path,label in issues:print(path,label)
print("PASS" if not issues else "FAIL",len(issues),"findings")
sys.exit(bool(issues))
