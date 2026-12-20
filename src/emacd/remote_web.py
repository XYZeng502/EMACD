"""Timestamped HTTP and browser evidence; no APK execution and no malware-label rules."""
from collections import defaultdict
from datetime import datetime,timezone
from html.parser import HTMLParser
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import urlsplit,urljoin
from urllib.request import Request,build_opener,HTTPRedirectHandler,ProxyHandler
from urllib.error import HTTPError
import hashlib,ipaddress,json,os,signal,socket,subprocess,sys,tempfile,time
from .ledger import save,read,file_hash,fingerprint

VERSION="remote-web-http-render-v1-20261125"
DEFAULTS={"http_timeout_seconds":20,"redirect_limit":10,"http_body_bytes":16777216,
    "navigation_timeout_ms":25000,"render_observe_ms":12000,"render_process_timeout_seconds":80,
    "response_body_bytes":16777216,"total_response_bytes":67108864,"max_browser_requests":200,
    "browser_parallelism":2,"chromium_sandbox":True,"allow_loopback_test":False,
    "user_agent":"Mozilla/5.0 (Linux; Android 10) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36"}
RENDER_GATE=BoundedSemaphore(DEFAULTS["browser_parallelism"])

def now():
    return datetime.now(timezone.utc).isoformat()

def public_url(url,allow_loopback=False):
    p=urlsplit(url)
    if p.scheme not in {"http","https"} or not p.hostname or p.username or p.password:
        raise ValueError("UNSUPPORTED_OR_CREDENTIALED_URL")
    if p.port not in {None,80,443} and not allow_loopback:
        raise ValueError("UNSUPPORTED_REMOTE_PORT")
    answers={row[4][0] for row in socket.getaddrinfo(p.hostname,p.port or (443 if p.scheme=="https" else 80),type=socket.SOCK_STREAM)}
    if not answers or any(not ipaddress.ip_address(a).is_global and not (allow_loopback and ipaddress.ip_address(a).is_loopback) for a in answers):
        raise ValueError("NON_PUBLIC_REMOTE_ADDRESS")
    return sorted(answers)

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

class HTMLFacts(HTMLParser):
    def __init__(self,url):
        super().__init__(convert_charrefs=True)
        self.url=url;self.title=[];self.text=[];self.forms=[];self.scripts=[];self.frames=[];self.links=[]
        self.depth=[];self.current_form=None
    def handle_starttag(self,tag,attrs):
        d=dict(attrs)
        if tag in {"title","script","style"}:self.depth.append(tag)
        if tag=="form":
            self.current_form={"action":urljoin(self.url,d.get("action","")),"method":d.get("method","get").upper(),"inputs":[]}
            self.forms.append(self.current_form)
        if tag in {"input","textarea","select"} and self.current_form is not None:
            self.current_form["inputs"].append({k:d[k] for k in ["type","name","autocomplete","placeholder"] if k in d})
        if tag=="script":
            self.scripts.append({"src":urljoin(self.url,d["src"]) if d.get("src") else None,"inline_chunks":[]})
        if tag in {"iframe","frame"} and d.get("src"):self.frames.append(urljoin(self.url,d["src"]))
        if tag=="a" and d.get("href"):self.links.append({"url":urljoin(self.url,d["href"]),"download_attribute":"download" in d})
    def handle_endtag(self,tag):
        if tag in self.depth:self.depth.remove(tag)
        if tag=="form":self.current_form=None
    def handle_data(self,data):
        if "title" in self.depth:self.title.append(data)
        if "script" in self.depth:
            if self.scripts:self.scripts[-1]["inline_chunks"].append(data)
        elif "style" not in self.depth and data.strip():self.text.append(data.strip())

def html_features(content,url,root):
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    p=HTMLFacts(url);p.feed(content)
    visible="\n".join(p.text);(root/"visible_text.txt").write_text(visible,encoding="utf-8")
    for index,script in enumerate(p.scripts):
        body="".join(script.pop("inline_chunks"))
        if body:
            path=root/("inline_%04d.js"%index);path.write_text(body,encoding="utf-8")
            script.update(inline_file=path.name,inline_sha256=file_hash(path),inline_chars=len(body))
    features={"title":"".join(p.title).strip(),"forms":p.forms,"scripts":p.scripts,"frames":p.frames,"links":p.links,
        "visible_text_chars":len(visible),"visible_text_excerpt":visible[:12000],"visible_text_excerpt_partial":len(visible)>12000,
        "visible_text_file":"visible_text.txt","semantics":"page structure observations; password fields and downloads alone do not prove phishing or malware"}
    save(root/"features.json",features)
    return features

def fetch_http(url,root,config):
    root=Path(root);root.mkdir(parents=True,exist_ok=True);hops=[];current=url;visited=set();started=time.monotonic()
    result={"started_at":now(),"requested_url":url,"hops":hops,"status":"ERROR"}
    opener=build_opener(ProxyHandler({}),NoRedirect())
    try:
        for number in range(config["redirect_limit"]+1):
            if current in visited:raise ValueError("REDIRECT_LOOP")
            visited.add(current);addresses=public_url(current,config["allow_loopback_test"])
            headers={"User-Agent":config["user_agent"],"Accept":"text/html,application/xhtml+xml,application/javascript,*/*;q=0.8","Accept-Encoding":"identity"}
            request=Request(current,headers=headers,method="GET")
            try:response=opener.open(request,timeout=config["http_timeout_seconds"])
            except HTTPError as exc:response=exc
            with response:
                status=response.code;response_headers=[list(pair) for pair in response.headers.items()];body=response.read(config["http_body_bytes"]+1)
                limited=len(body)>config["http_body_bytes"];body=body[:config["http_body_bytes"]]
                name="response_%02d.body"%number;(root/name).write_bytes(body)
                row={"url":current,"status_code":status,"resolved_addresses":addresses,"request_headers":headers,
                    "response_headers":response_headers,"body_file":name,"body_sha256":file_hash(root/name),"captured_bytes":len(body),
                    "body_complete":not limited,"observed_at":now()}
                hops.append(row)
                location=response.headers.get("Location")
                if status in {301,302,303,307,308} and location:
                    current=urljoin(current,location);continue
                content_type=response.headers.get("Content-Type","")
                encoding=response.headers.get_content_charset() or "utf-8"
                text=body.decode(encoding,errors="replace")
                features=html_features(text,current,root) if ("html" in content_type.lower() or "<html" in text[:1000].lower()) else {}
                result.update(status="BODY_LIMIT" if limited else "FETCHED" if 200<=status<300 else "HTTP_ERROR",
                    final_url=current,status_code=status,content_type=content_type,body_complete=not limited,features=features)
                break
        else:raise ValueError("REDIRECT_LIMIT")
    except Exception as exc:
        result.update(status="FETCH_FAILED",error_type=type(exc).__name__,error=str(exc))
    result.update(ended_at=now(),wall_seconds=time.monotonic()-started)
    save(root/"result.json",result);return result

def render_page(url,root,config):
    root=Path(root);root.mkdir(parents=True,exist_ok=True);save(root/"config.json",config)
    report=root/"result.json";started=time.monotonic()
    with tempfile.TemporaryDirectory(prefix="mard-browser-") as home:
        env={k:v for k,v in os.environ.items() if k in {"PATH","LD_LIBRARY_PATH","LANG","LC_ALL","TZ","SYSTEMROOT","SystemRoot","WINDIR","TEMP","TMP"}}
        env.update(HOME=home,TMPDIR=home,PLAYWRIGHT_BROWSERS_PATH=os.environ.get("PLAYWRIGHT_BROWSERS_PATH",str(Path.home()/".cache/ms-playwright")))
        command=[sys.executable,"-m","emacd.remote_web_render",url,str(root),str(root/"config.json")]
        with (root/"worker.log").open("wb") as log:
            proc=subprocess.Popen(command,cwd=Path(__file__).resolve().parent.parent,env=env,stdin=subprocess.DEVNULL,
                stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
            try:proc.wait(timeout=config["render_process_timeout_seconds"])
            except subprocess.TimeoutExpired:
                _terminate_render(proc)
                save(report,{"status":"RENDER_TIMEOUT","requested_url":url,"observed_at":now(),"artifacts_may_be_partial":True})
    value=read(report) if report.exists() else {"status":"RENDER_FAILED","requested_url":url,"worker_log":"worker.log"}
    value.update(wall_seconds=time.monotonic()-started);save(report,value);return value

def url_bindings(evidence):
    found=defaultdict(list)
    for identity,item in evidence.items():
        if item["predicate"]!="WEBVIEW_STATIC_CONTEXT":continue
        for call in item["fact"].get("navigation_calls",[]):
            for argument in call.get("arguments",[]):
                values=[(v,"LOCAL_CONSTANTS",None) for v in argument.get("constant_values",[])]
                for candidate in argument.get("static_field_candidates",[]):
                    values.extend((v,"STATIC_FIELD_WRITE_CANDIDATE",candidate) for v in candidate["value"].get("constant_values",[]))
                for value,resolution,origin in values:
                    p=urlsplit(value)
                    if p.scheme in {"http","https"} and p.hostname:
                        found[value].append({"source_evidence_id":identity,"source_artifact":item["provenance"]["artifact"],
                            "source_artifact_sha256":item["provenance"]["artifact_sha256"],"source_site_ids":item["site_ids"],
                            "caller":call["caller"],"ordinal":call["ordinal"],"callee":call["callee"],
                            "resolution":resolution,"field_assignment":origin})
    return dict(found)

def collect_into_ledger(ledger,sha,config):
    from .evidence_verifier import verify_evidence
    verified={i:f for i,f in ledger.evidence.items() if verify_evidence(f,sha)}
    bindings=url_bindings(verified);rows=[]
    version=fingerprint(VERSION,file_hash(Path(__file__)),file_hash(Path(__file__).with_name("remote_web_render.py")),config)
    for url,sources in bindings.items():
        root=ledger.root/"remote_web"/hashlib.sha256(url.encode()).hexdigest()[:24];root.mkdir(parents=True,exist_ok=True)
        start=time.monotonic()
        with ledger.stage("tier2_remote_http"):
            http=fetch_http(url,root/"http",config)
        with ledger.stage("tier2_remote_render"):
            with RENDER_GATE:render=render_page(url,root/"render",config)
        usable=http.get("status")=="FETCHED" or render.get("status")=="RENDERED"
        limitations=["CURRENT_WEB_CAPTURE_NOT_HISTORICAL_APK_BEHAVIOR","BROWSER_OBSERVATION_NOT_APK_EXECUTION"]
        if not usable:limitations.append("REMOTE_CONTENT_UNAVAILABLE")
        if not http.get("body_complete",False):limitations.append("HTTP_BODY_INCOMPLETE_OR_UNAVAILABLE")
        if render.get("status")!="RENDERED":limitations.append("BROWSER_RENDER_INCOMPLETE_OR_UNAVAILABLE")
        if render.get("blocked_requests"):limitations.append("BROWSER_REQUEST_SCOPE_LIMIT")
        manifest=[{"path":str(p.relative_to(root)),"sha256":file_hash(p),"bytes":p.stat().st_size}
            for p in sorted(root.rglob("*")) if p.is_file()]
        fact={"schema_version":VERSION,"apk_sha256":sha,"url":url,"observed_at":now(),"source_bindings":sources,
            "http":http,"browser":render,"artifact_manifest":manifest,"coverage_limits":limitations,
            "temporal_scope":"current capture only; unavailable content does not imply benignness",
            "apk_execution_observed":False}
        result=root/"observation.json";save(result,fact)
        meta={"tool":"remote_web_capture","status":"PARTIAL","artifact":str(result),"artifact_sha256":file_hash(result),
            "scope":{"apk_sha256":sha,"operation":"remote_web","url":url},"config_id":version,
            "cache_hit":False,"wall_seconds":time.monotonic()-start,"cpu_seconds":None,"limitations":limitations,
            "url":url,"http_capture_status":http["status"],"browser_capture_status":render["status"],
            "remote_capture_usable":usable,"http_hops":len(http.get("hops",[])),"browser_requests":render.get("request_count",0)}
        ledger.event("tool","tier2_remote_capture",**meta);ledger.log("tool_costs.jsonl",meta)
        identity=ledger.add(meta,"REMOTE_WEB_CONTENT",tuple(dict.fromkeys(s for b in sources for s in b["source_site_ids"])),
            fact,observation="OBSERVED" if usable else "INCONCLUSIVE",limitations=limitations)
        row={"url":url,"evidence_id":identity,"http_status":http["status"],"browser_status":render["status"],
            "artifact":str(result),"wall_seconds":meta["wall_seconds"]}
        rows.append(row);ledger.log("remote_web_captures.jsonl",row)
    if not bindings:ledger.event("remote_web_capture","tier2_initial",status="SKIPPED",reason="NO_VERIFIED_STATIC_HTTP_URL")
    return rows

def verify_remote_artifact(fact,data,artifact,scope):
    if fact!=data or data.get("apk_sha256")!=scope.get("apk_sha256") or data.get("url")!=scope.get("url"):
        return False
    root=Path(artifact).resolve().parent
    for row in data.get("artifact_manifest",[]):
        path=(root/row["path"]).resolve()
        if not path.is_relative_to(root) or not path.is_file() or file_hash(path)!=row["sha256"]:return False
    for binding in data.get("source_bindings",[]):
        if file_hash(binding["source_artifact"])!=binding["source_artifact_sha256"]:return False
        source=read(binding["source_artifact"])
        matching=[call for call in source.get("navigation_calls",[]) if all(call.get(k)==binding.get(k) for k in ("caller","ordinal","callee"))]
        derived=False
        for call in matching:
            for argument in call.get("arguments",[]):
                if data["url"] in argument.get("constant_values",[]):derived=True
                for candidate in argument.get("static_field_candidates",[]):
                    if data["url"] in candidate.get("value",{}).get("constant_values",[]):derived=True
        if not derived:return False
    return bool(data.get("source_bindings")) and bool(data.get("artifact_manifest")) and data.get("apk_execution_observed") is False


def project_remote(fact):
    """Keep decision-relevant page facts once; raw captures stay hash-addressable."""
    http=fact["http"];browser=fact["browser"]
    return {"url":fact["url"],"observed_at":fact["observed_at"],"source_bindings":fact["source_bindings"],
        "http":{k:http[k] for k in ("status","status_code","final_url","body_complete","content_type","features","error_type","error") if k in http},
        "redirects":[{k:hop[k] for k in ("url","status_code","body_sha256","observed_at")} for hop in http.get("hops",[])],
        "browser":{k:browser[k] for k in ("status","final_url","navigation_status_code","features","page_errors","navigation_error","error_type","error","frame_urls","browser_version","dom_capture_scope","screenshot_scope") if k in browser},
        "network_observations":[{k:response[k] for k in ("url","status_code","resource_type","method","request_post_data","body_capture","body_sha256") if k in response}
            for response in browser.get("responses",[])],
        "blocked_requests":browser.get("blocked_requests",[]),"coverage_limits":fact["coverage_limits"],
        "temporal_scope":fact["temporal_scope"],"apk_execution_observed":False}


def _terminate_render(proc):
 if os.name=="nt":
  subprocess.run(["taskkill","/PID",str(proc.pid),"/T","/F"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 else:os.killpg(proc.pid,signal.SIGKILL)
 proc.wait()
