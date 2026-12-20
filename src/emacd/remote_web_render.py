"""Ephemeral Chromium observer. Runs in a key-free subprocess; never launches APKs."""
from pathlib import Path
import asyncio,json,sys,time,traceback
from .remote_web import public_url,html_features,now
from .ledger import save,file_hash

async def capture(url,root,config):
    from playwright.async_api import async_playwright
    root=Path(root);root.mkdir(parents=True,exist_ok=True)
    started=time.monotonic();responses=[];blocked=[];errors=[];console=[];pending=[];total_bytes=0;request_count=0
    accepting=True;browser=None;context=None
    report={"status":"RENDER_FAILED","requested_url":url,"started_at":now(),"blocked_requests":blocked,
        "page_errors":errors,"responses":responses,"browser_environment":"ephemeral mobile Chromium; no APK execution",
        "chromium_sandbox_requested":config["chromium_sandbox"],"user_agent":config["user_agent"]}
    public_url(url,config["allow_loopback_test"])
    async with async_playwright() as p:
        try:
            browser=await p.chromium.launch(**({"executable_path":config["browser_executable_path"]} if config.get("browser_executable_path") else {}),headless=True,chromium_sandbox=config["chromium_sandbox"],
                args=["--disable-dev-shm-usage","--force-webrtc-ip-handling-policy=disable_non_proxied_udp"])
            report["browser_version"]=browser.version
            context=await browser.new_context(user_agent=config["user_agent"],viewport={"width":390,"height":844},
                is_mobile=True,has_touch=True,accept_downloads=False,service_workers="block",
                record_har_path=str(root/"network.har.zip"),record_har_content="attach",record_har_mode="full")
            async def route_handler(route):
                nonlocal request_count
                request_count+=1;request=route.request
                try:
                    if request_count>config["max_browser_requests"]:raise ValueError("BROWSER_REQUEST_LIMIT")
                    await asyncio.to_thread(public_url,request.url,config["allow_loopback_test"])
                except Exception as exc:
                    blocked.append({"url":request.url,"method":request.method,"reason":str(exc)})
                    await route.abort();return
                await route.continue_()
            await context.route("**/*",route_handler)
            async def close_socket(ws):
                blocked.append({"url":ws.url,"reason":"WEBSOCKET_OUTSIDE_CAPTURE_SCOPE"})
                await ws.close()
            await context.route_web_socket("**/*",close_socket)
            async def save_response(response):
                nonlocal total_bytes
                row={"url":response.url,"status_code":response.status,"resource_type":response.request.resource_type,
                    "method":response.request.method,"observed_at":now()}
                responses.append(row)
                try:
                    row["headers"]=await response.all_headers()
                    row["request_headers"]=await response.request.all_headers()
                    row["request_post_data"]=response.request.post_data
                    row["server_addr"]=await response.server_addr()
                    kind=row["headers"].get("content-type","").lower()
                    textual=any(s in kind for s in ["text/","javascript","json","xml"]) or row["resource_type"] in {"document","script"}
                    if not textual:row["body_capture"]="NON_TEXT_RESOURCE_IN_HAR";return
                    if int(row["headers"].get("content-length","0") or "0")>config["response_body_bytes"]:
                        row["body_capture"]="RESPONSE_BODY_LIMIT";return
                    body=await response.body()
                    if len(body)>config["response_body_bytes"] or total_bytes+len(body)>config["total_response_bytes"]:
                        row["body_capture"]="RESPONSE_OR_TOTAL_BODY_LIMIT";return
                    total_bytes+=len(body);path=root/"responses"/("%04d.body"%responses.index(row))
                    path.parent.mkdir(exist_ok=True);path.write_bytes(body)
                    row.update(body_capture="SAVED_COMPLETE",body_file=str(path.relative_to(root)),body_sha256=file_hash(path),body_bytes=len(body))
                except Exception as exc:row.update(body_capture="UNAVAILABLE",error_type=type(exc).__name__,error=str(exc))
            def response_event(response):
                if accepting:pending.append(asyncio.create_task(save_response(response)))
            context.on("response",response_event)
            page=await context.new_page()
            page.on("pageerror",lambda e:errors.append(str(e)))
            page.on("console",lambda m:console.append({"type":m.type,"text":m.text}) if len(console)<1000 else None)
            page.on("dialog",lambda d:asyncio.create_task(d.dismiss()))
            page.on("download",lambda d:asyncio.create_task(d.cancel()))
            async def close_popup(popup):
                blocked.append({"url":popup.url,"reason":"POPUP_CLOSED"})
                await popup.close()
            context.on("page",lambda popup:asyncio.create_task(close_popup(popup)))
            response=None
            try:
                response=await page.goto(url,wait_until="domcontentloaded",timeout=config["navigation_timeout_ms"])
            except Exception as exc:
                report["navigation_error"]={"type":type(exc).__name__,"message":str(exc)}
            await asyncio.sleep(config["render_observe_ms"]/1000)
            accepting=False
            if pending:
                done,remaining=await asyncio.wait(pending,timeout=10)
                for task in remaining:task.cancel()
                if remaining:errors.append("RESPONSE_CAPTURE_DEADLINE")
            dom=await page.content();(root/"dom.html").write_text(dom,encoding="utf-8")
            features=html_features(dom,page.url,root)
            try:await page.screenshot(path=str(root/"screenshot.png"),full_page=False,timeout=10000)
            except Exception as exc:report["screenshot_error"]=str(exc)
            final_status=response.status if response else None
            report.update(status="RENDERED" if final_status is not None and 200<=final_status<300 else "HTTP_ERROR" if final_status is not None else "NAVIGATION_FAILED",
                final_url=page.url,navigation_status_code=final_status,features=features,
                frame_urls=[f.url for f in page.frames],body_bytes_captured=total_bytes,request_count=request_count,
                dom_capture_scope="top-level DOM; subresource responses recorded separately",
                screenshot_scope="viewport only",request_scope="public HTTP/S; no user credentials, downloads, popups, service workers or WebSockets")
        except Exception as exc:
            report.update(error_type=type(exc).__name__,error=str(exc))
        finally:
            accepting=False
            save(root/"console.json",console)
            if context is not None:
                try:await context.close()
                except Exception as exc:errors.append("CONTEXT_CLOSE:"+str(exc))
            if browser is not None:
                try:await browser.close()
                except Exception:pass
    report.update(ended_at=now(),wall_seconds=time.monotonic()-started)
    save(root/"result.json",report);return report

def main():
    url,root,config=sys.argv[1:];settings=json.loads(Path(config).read_text())
    try:asyncio.run(capture(url,root,settings))
    except Exception as exc:
        save(Path(root)/"result.json",{"status":"RENDER_FAILED","requested_url":url,"observed_at":now(),"error_type":type(exc).__name__,"error":str(exc)})
if __name__=="__main__":main()
