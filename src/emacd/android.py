"""Static Android analysis adapters and identity checks."""
from collections import Counter, defaultdict
from contextlib import contextmanager
from . import file_lock as fcntl
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time
from zipfile import ZipFile

from .ledger import STATUSES, file_hash, fingerprint, read, save
from .schemas import validate_worker_payload

OPERATIONS = {"index": "apk_index", "graph": "android_callgraph",
              "flow": "flowdroid", "slice": "local_def_use", "context": "method_context", "webview": "webview_static_analysis"}
DEX_NAME = re.compile(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex")
RULE = re.compile(r"^\s*((<.*\)>).*?)->\s*(_SOURCE_|_SINK_|_BOTH_)\s*$")


def dex_owners(apk):
    found = defaultdict(set)
    resources = defaultdict(int)
    with ZipFile(apk) as zipped:
        for name in zipped.namelist():
            if name.startswith("assets/"):
                resources["assets"] += 1
                if name.lower().endswith((".html", ".js")):
                    resources["bundled_web_assets"] += 1
            if name.startswith("lib/") and name.endswith(".so"):
                resources["native_libraries"] += 1
            if not DEX_NAME.fullmatch(name):
                continue
            meta = zipped.getinfo(name)
            if not 112 <= meta.file_size <= 128 * 1024 * 1024:
                raise ValueError("DEX_SIZE_OUT_OF_RANGE")
            data = zipped.read(name)
            if data[:4] != b"dex\n":
                raise ValueError("INVALID_DEX_HEADER")
            def u32(offset):
                return struct.unpack_from("<I", data, offset)[0]
            strings, str_base, types, type_base = (u32(i) for i in (56, 60, 64, 68))
            classes, class_base = (u32(i) for i in (96, 100))
            for count, base, stride in ((strings,str_base,4), (types,type_base,4), (classes,class_base,32)):
                if count > 2_000_000 or base + count * stride > len(data):
                    raise ValueError("INVALID_DEX_TABLE")
            for i in range(classes):
                t = u32(class_base + 32 * i)
                if t >= types:
                    raise ValueError("INVALID_DEX_TYPE")
                s = u32(type_base + 4 * t)
                if s >= strings:
                    raise ValueError("INVALID_DEX_STRING_ID")
                start = u32(str_base + 4 * s)
                if start >= len(data):
                    raise ValueError("INVALID_DEX_STRING_OFFSET")
                for _ in range(5):
                    if start >= len(data):
                        raise ValueError("INVALID_DEX_STRING")
                    byte = data[start]
                    start += 1
                    if byte < 128:
                        break
                end = data.find(b"\0", start, min(len(data), start + 65536))
                if end < 0:
                    raise ValueError("INVALID_DEX_DESCRIPTOR")
                descriptor = data[start:end].decode("utf-8", errors="surrogatepass")
                if descriptor.startswith("L") and descriptor.endswith(";"):
                    normalized = descriptor[1:-1].replace("/", ".")
                    normalized = normalized.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
                    found[normalized].add(name)
    return {k: next(iter(v)) for k, v in found.items() if len(v) == 1}, dict(resources)


@contextmanager
def locked(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


class Android:
    def __init__(self, tools, results, java, heap, timeouts):
        self.tools = Path(tools).resolve()
        self.results = Path(results).resolve()
        self.jar = self.tools / "FlowDroidExecutor.jar"
        self.platform = self.tools / "android-36/android.jar"
        self.rules = self.tools / "SourcesAndSinks.txt"
        self.worker = Path(__file__).parent / "java/MardWorker.java"
        java_path = java or shutil.which("java")
        if not java_path:
            raise FileNotFoundError("A JDK is required; configure tools.java or put java on PATH")
        self.java = Path(java_path).resolve()
        self.javac = self.java.with_name("javac.exe" if os.name == "nt" else "javac")
        self.heap = heap
        self.timeouts = timeouts
        self.config_id = fingerprint(*(file_hash(p) for p in (self.jar, self.platform, self.rules, self.worker, self.java, Path(__file__))), heap)
        self.classes = self.results / "build" / self.config_id[:20]
        self.rules_by_direction = defaultdict(set)
        self.rules_by_signature = defaultdict(list)
        for line in self.rules.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            found = RULE.match(line)
            if found:
                prefix, signature, marker = found.groups()
                self.rules_by_signature[signature].append((prefix.rstrip(), marker))
                for direction, selected in (("forward", "_SOURCE_"), ("backward", "_SINK_")):
                    if marker in (selected, "_BOTH_"):
                        self.rules_by_direction[direction].add(signature)
        with locked(self.classes / ".compile.lock"):
            if not (self.classes / "MardWorker.class").is_file():
                subprocess.run([self.javac, "-encoding", "UTF-8", "-cp", self.jar,
                                "-d", self.classes, self.worker], timeout=90, check=True)

    def targeted_rules(self, source_signature, sink_signature):
        """Derive a FlowDroid profile from configured, direction-compatible rules only."""
        selected = set()
        for signature, direction, marker in ((source_signature, "forward", "_SOURCE_"),
                                             (sink_signature, "backward", "_SINK_")):
            if signature not in self.rules_by_direction[direction]:
                raise ValueError("UNCONFIGURED_FLOW_ENDPOINT")
            selected.update(f"{prefix} -> {marker}" for prefix, original in self.rules_by_signature[signature]
                            if original in (marker, "_BOTH_"))
        if source_signature == sink_signature:
            selected = {line.rsplit(" -> ", 1)[0] + " -> _BOTH_" for line in selected}
        content = ("\n".join(sorted(selected)) + "\n").encode("utf-8")
        key = fingerprint(self.config_id, sorted(selected))
        path = self.results / "flow_profiles" / f"{key}.txt"
        with locked(path.with_suffix(".lock")):
            if path.is_file():
                if path.read_bytes() != content:
                    raise ValueError("FLOW_PROFILE_HASH_MISMATCH")
            else:
                tmp = path.with_suffix(".tmp")
                tmp.write_bytes(content)
                os.replace(tmp, path)
        return path

    def execute(self, ledger, stage, apk, sha, op, args=(), namespace="common", cache_only=False):
        args = tuple(str(a) if isinstance(a, Path) else a for a in args)
        timeout = self.timeouts.get(op, self.timeouts["context"])
        key = fingerprint(self.config_id, sha, op, list(args), timeout, namespace)
        out = self.results / "tool_cache" / key[:2] / key
        with locked(out / ".lock"):
            return self._execute_locked(ledger, stage, apk, sha, op, args, key, out, timeout, cache_only)

    def _execute_locked(self, ledger, stage, apk, sha, op, args, key, out, timeout, cache_only):
        result_file = out / "result.json"
        started = time.monotonic()
        cached = False
        cpu = None
        if result_file.exists():
            try:
                data = read(result_file)
                cached = data["status"] in {"SUCCESS", "PARTIAL"}
            except (OSError, ValueError, KeyError):
                pass
        if not cached and cache_only:
            data = {"status": "SKIPPED", "reason": "CACHE_MISS", "coverage_gaps": ["CACHE_MISS"]}
            result_file = out / f"lookup-{time.time_ns()}.json"
            save(result_file, data)
        elif not cached:
            with tempfile.TemporaryDirectory(prefix="mard-worker-") as temp:
                temp = Path(temp)
                raw = temp / "worker.json"
                log = out / f"worker-{time.time_ns()}.log"
                argv = [self.java, f"-Xmx{self.heap}", "-cp", os.pathsep.join(map(str, (self.classes, self.jar))),
                        "MardWorker", op, apk, self.platform, raw, *map(str,args)]
                env = {k:v for k,v in os.environ.items()
                       if not any(x in k.upper() for x in ("API_KEY", "TOKEN", "PASSWORD", "SECRET"))}
                ledger.event("tool_start", stage, tool=OPERATIONS[op], request_id=key)
                try:
                    with log.open("wb") as f:
                        proc = subprocess.run(argv, cwd=temp, env=env, stdout=f, stderr=subprocess.STDOUT,
                                              timeout=timeout)
                    data = read(raw) if raw.exists() else {"status": "ERROR", "error_type": "NO_JSON"}
                    if proc.returncode != 0:
                        data["status"] = "ERROR"
                        data["return_code"] = proc.returncode
                    validate_worker_payload(op, data)
                    cpu = data.get("cpu_seconds")
                    if op in {"flow", "graph"}:
                        warnings, gaps = 0, set()
                        if op == "graph" and data.get("unresolved_edges", 0):
                            gaps.add("UNRESOLVED_GRAPH_EDGES")
                        if op == "graph" and data.get("limit") == "EDGE_LIMIT":
                            gaps.add("GRAPH_EDGE_LIMIT")
                        with log.open(encoding="utf-8", errors="replace") as f:
                            for line in f:
                                warnings += "Line does not match:" in line
                                if "No sources found, aborting analysis" in line:
                                    gaps.add("NO_MODELED_SOURCE")
                                if "No sinks found, aborting analysis" in line:
                                    gaps.add("NO_MODELED_SINK")
                                if "Callback analysis aborted" in line or "Callback analysis timed out" in line:
                                    gaps.add("CALLBACK_COVERAGE_PARTIAL")
                        data["rule_parse_warnings"] = warnings
                        data["coverage_gaps"] = sorted(gaps)
                        if gaps and data["status"] == "SUCCESS":
                            data["status"] = "PARTIAL"
                    if op == "index" and data["status"] in {"SUCCESS","PARTIAL"}:
                        try:
                            classes, resources = dex_owners(apk)
                        except (OSError, ValueError, struct.error, UnicodeError):
                            classes, resources = {}, {}
                            data["status"] = "PARTIAL"
                            data["dex_mapping"] = "FAILED"
                        data["profile"]["resources"] = resources
                        positions = Counter((s["caller"], s["callee"], s["offset"]) for s in data["sites"])
                        for site in data["sites"]:
                            site["dex_id"] = classes.get(site["owner"])
                            position = site["caller"], site["callee"], site["offset"]
                            exact = (site["dex_id"] is not None and type(site["offset"]) is int
                                     and site["offset"] >= 0 and positions[position] == 1)
                            location = site["offset"] if exact else [self.config_id, site["ordinal"]]
                            site["resolution"] = "EXACT" if exact else "ARTIFACT_LOCAL"
                            site["call_site_id"] = "cs_" + fingerprint(
                                sha, site["dex_id"], site["caller"], site["callee"], location
                            )[:40]
                    if data["status"] == "PARTIAL" and not data.get("coverage_gaps") and not data.get("limit"):
                        fallback = {
                            "index": "PARTIAL_INDEX_COVERAGE",
                            "graph": "PARTIAL_GRAPH_COVERAGE",
                            "flow": "PARTIAL_FLOW_COVERAGE",
                            "slice": "SLICE_TRUNCATED" if data.get("truncated") else "PARTIAL_SLICE_COVERAGE",
                            "context": "METHOD_CONTEXT_TRUNCATED" if data.get("truncated") else "PARTIAL_CONTEXT_COVERAGE",
                        }
                        data["coverage_gaps"] = [fallback[op]]
                except subprocess.TimeoutExpired:
                    data = {"status": "TIMEOUT"}
                except (OSError, ValueError, KeyError, TypeError) as error:
                    data = {"status": "ERROR", "error_type": type(error).__name__}
                data["worker_log"] = str(log)
            # Usable immutable artifacts are cached. Failures remain separate attempts.
            result_file = result_file if data["status"] in {"SUCCESS", "PARTIAL"} else out / f"attempt-{time.time_ns()}.json"
            save(result_file, data)
        limitations = list(data.get("coverage_gaps", []))
        if data.get("limit"):
            limitations.append(str(data["limit"]))
        metadata = {"request_id": key, "tool": OPERATIONS[op], "version": self.config_id,
                    "status": data["status"], "observation": "INCONCLUSIVE",
                    "artifact": str(result_file), "artifact_sha256": file_hash(result_file),
                    "config_id": self.config_id, "scope": {"apk_sha256": sha, "operation": op, "args": list(args)},
                    "analysis_scope": {"apk_sha256": sha, "operation": op, "args": list(args)},
                    "coverage": {"completed": data["status"] == "SUCCESS", "limitations": limitations},
                    "limitations": limitations,
                    "errors": [data.get("error_type") or data.get("reason")] if data["status"] not in {"SUCCESS", "PARTIAL"} else [],
                    "artifacts": [{"artifact_id": key, "kind": op.upper(), "uri": str(result_file),
                                   "sha256": file_hash(result_file)}],
                    "cache_hit": cached, "cache_only": cache_only,
                    "wall_seconds": time.monotonic() - started, "cpu_seconds": cpu,
                    "runtime_ms": int((time.monotonic() - started) * 1000),
                    "cpu_ms": int(cpu * 1000) if type(cpu) in (int, float) else None}
        ledger.event("tool", stage, **metadata)
        ledger.log("tool_costs.jsonl", metadata)
        return metadata, data


def exact_lookup(sites):
    mapping = defaultdict(list)
    for s in sites:
        if s["resolution"] == "EXACT":
            mapping[s["caller"], s["callee"], s["offset"]].append(s["call_site_id"])
    return {k:v[0] for k,v in mapping.items() if len(v) == 1}


def endpoint(point, lookup):
    return lookup.get((point.get("caller"), point.get("callee"), point.get("offset")))
