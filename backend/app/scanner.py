"""Bounded, application-controlled ZAP crawling and passive analysis.

The UI never talks to ZAP or receives its API key. The registered target scope
is enforced by a per-assessment context and again when persisting results.
"""
import asyncio
import os
from collections.abc import Callable
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException

SPIDER_POLLS = 180
PASSIVE_POLLS = 120
POLL_SECONDS = 1
SQL_POLLS = 150


class ScanCancelled(Exception):
    pass


def scanner_base_url() -> str:
    # Support the legacy name, but use the name already set in Docker Compose.
    value = (os.getenv("ZAP_BASE_URL") or os.getenv("ZAP_API_URL") or "").strip().rstrip("/")
    if not value or not os.getenv("ZAP_API_KEY", "").strip():
        raise HTTPException(503, "The OWASP ZAP scanner is not configured. Start the Docker scanner service or configure ZAP_BASE_URL and ZAP_API_KEY on the backend.")
    if not value.startswith(("http://", "https://")):
        value = "http://" + value
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise HTTPException(503, "The OWASP ZAP scanner URL is invalid.")
    return value


def scanner_headers() -> dict:
    headers = {"X-ZAP-API-Key": os.environ["ZAP_API_KEY"].strip()}
    # ZAP identifies its API using Host. Set this only when port forwarding
    # changes the external port (otherwise ZAP treats the request as proxy traffic).
    if os.getenv("ZAP_API_HOST_HEADER", "").strip():
        headers["Host"] = os.environ["ZAP_API_HOST_HEADER"].strip()
    return headers


async def zap_call(client: httpx.AsyncClient, path: str, **params) -> dict:
    response = await client.get(scanner_base_url() + path, params=params,
                                headers=scanner_headers())
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict) or payload.get("code"):
        # Do not propagate ZAP messages which can echo credentials or URLs.
        raise RuntimeError("OWASP ZAP rejected a scanner operation. Check the scanner service logs.")
    return payload


async def crawl_and_analyze(target, configuration: dict, progress: Callable, scan_id: str) -> dict:
    from .main import scope_regex, url_in_scope, validate_public_http_url

    seeds = list(dict.fromkeys(validate_public_http_url(value) for value in target.in_scope))
    if not seeds or not all(url_in_scope(value, target) for value in seeds):
        raise RuntimeError("The saved crawl scope is invalid.")
    exclusions = [validate_public_http_url(value) for value in target.out_of_scope]
    discovered: list[str] = []
    spiders: list[str] = []
    crawl_finished = False
    active_ids: list[str] = []
    active_finished = False
    extra_alerts: list[dict] = []
    network_ports: list[dict] = []
    tools = {key: {"status": "pending", "findings": 0} for key in ("crawler", "nmap", "zap", "sqli", "dir_bruter")}
    if not configuration.get("directory_scan"):
        tools["dir_bruter"] = {"status": "skipped", "findings": 0, "detail": "Not selected for this assessment."}
    passive_enabled = configuration.get("passive_scan", True)
    if not passive_enabled:
        tools["zap"] = {"status": "skipped", "findings": 0, "detail": "Not selected for this assessment."}
    if not configuration.get("nmap_scan"):
        tools["nmap"] = {"status": "skipped", "findings": 0, "detail": "Not selected for this assessment."}
    if not configuration.get("active_scan"):
        tools["sqli"] = {"status": "skipped", "findings": 0, "detail": "Active SQL injection checks were not authorized."}
    save_progress = progress
    def progress(stage, percent, details):
        save_progress(stage, percent, {**details, "tool_results": tools, "network_ports": network_ports})
    async with httpx.AsyncClient(timeout=httpx.Timeout(20, connect=5), follow_redirects=False) as client:
        call = lambda path, **params: zap_call(client, path, **params)
        try:
            progress("scope", 5, {})
            if configuration.get("nmap_scan"):
                from .network_scan import scan_web_ports
                tools["nmap"]["status"] = "running"
                try:
                    result = await scan_web_ports(target.url, lambda: progress("nmap", 10, {}))
                    network_ports = result["ports"]
                    extra_alerts.extend(result["alerts"])
                    tools["nmap"] = {"status": "complete", "findings": len(result["alerts"]), "detail": "TCP ports: " + ", ".join(map(str, result["ports_requested"]))}
                    progress("nmap", 20, {})
                except Exception:
                    tools["nmap"]["status"] = "failed"
                    progress("nmap", 10, {})
                    raise
            await call("/JSON/core/action/newSession/", name=scan_id, overwrite="true")
            context_name = "workbench_" + scan_id.replace("-", "")
            context = await call("/JSON/context/action/newContext/", contextName=context_name)
            for seed in seeds:
                await call("/JSON/context/action/includeInContext/", contextName=context_name, regex=scope_regex(seed))
            for excluded in exclusions:
                await call("/JSON/context/action/excludeFromContext/", contextName=context_name, regex=scope_regex(excluded))
            await call("/JSON/context/action/setContextInScope/", contextName=context_name, booleanInScope="true")
            await call("/JSON/pscan/action/setScanOnlyInScope/", onlyInScope="true")
            await call("/JSON/pscan/action/enableAllScanners/" if passive_enabled else "/JSON/pscan/action/disableAllScanners/")
            # These are scanner options, not parameters of spider/action/scan.
            await call("/JSON/spider/action/setOptionMaxDepth/", Integer=configuration.get("max_depth", 2))
            await call("/JSON/spider/action/setOptionMaxDuration/", Integer=3)
            await call("/JSON/spider/action/setOptionProcessForm/", Boolean="false")
            await call("/JSON/spider/action/setOptionPostForm/", Boolean="false")
            await call("/JSON/spider/action/setOptionParseRobotsTxt/", Boolean="false")
            await call("/JSON/spider/action/setOptionParseSitemapXml/", Boolean="false")
            tools["crawler"]["status"] = "running"
            for index, seed in enumerate(seeds):
                progress("crawl", 20 + round(30 * index / len(seeds)), {"discovered_endpoints": discovered})
                result = await call("/JSON/spider/action/scan/", url=seed, contextName=context_name,
                                    subtreeOnly="true", recurse="true", maxChildren=configuration.get("max_children", 10))
                spider_id = str(result.get("scan", ""))
                if not spider_id.isdigit():
                    raise RuntimeError("OWASP ZAP did not return a crawler identifier.")
                spiders.append(spider_id)
                for _ in range(SPIDER_POLLS):
                    state = await call("/JSON/spider/view/status/", scanId=spider_id)
                    percent = max(0, min(100, int(state.get("status", 0))))
                    results = await call("/JSON/spider/view/results/", scanId=spider_id)
                    for url in results.get("results", []):
                        if isinstance(url, str) and url_in_scope(url, target) and url not in discovered and len(discovered) < 250:
                            discovered.append(url)
                    progress("crawl", 20 + round(30 * (index + percent / 100) / len(seeds)),
                             {"discovered_endpoints": discovered, "spider_percent": percent})
                    if percent >= 100:
                        break
                    await asyncio.sleep(POLL_SECONDS)
                else:
                    raise RuntimeError("The website crawler exceeded its three-minute limit.")
            crawl_finished = True
            tools["crawler"] = {"status": "complete", "findings": 0, "detail": f"{len(discovered)} URLs discovered"}
            if configuration.get("directory_scan"):
                from .directory_scan import discover_directories
                tools["dir_bruter"]["status"] = "running"
                def directory_progress(requests, findings):
                    tools["dir_bruter"].update(findings=findings, detail=f"{requests} of at most 40 requests")
                    progress("dir_bruter", 52, {"discovered_endpoints": discovered})
                try:
                    result = await discover_directories(target, directory_progress)
                    extra_alerts.extend(result["alerts"])
                    for alert in result["alerts"]:
                        if alert["url"] not in discovered and len(discovered) < 250:
                            discovered.append(alert["url"])
                    tools["dir_bruter"] = {"status": "complete", "findings": len(result["alerts"]),
                        "detail": f"{result['requests']} requests · wildcard responses filtered"}
                    progress("dir_bruter", 54, {"discovered_endpoints": discovered})
                except Exception:
                    tools["dir_bruter"]["status"] = "failed"
                    progress("dir_bruter", 52, {})
                    raise
            if configuration.get("active_scan"):
                # Use a dedicated policy with only the released SQL injection rule.
                # Other active rules are never enabled by this assessment.
                tools["sqli"]["status"] = "running"
                progress("sqli", 55, {"discovered_endpoints": discovered})
                policy = "sql_" + scan_id.replace("-", "")
                try:
                    await call("/JSON/ascan/action/addScanPolicy/", scanPolicyName=policy)
                    await call("/JSON/ascan/action/disableAllScanners/", scanPolicyName=policy)
                    available = await call("/JSON/ascan/view/scanners/", scanPolicyName=policy)
                    if not any(str(rule.get("id")) == "40018" for rule in available.get("scanners", [])):
                        raise RuntimeError("The ZAP SQL injection rule 40018 is unavailable. Install the release active scan rules.")
                    await call("/JSON/ascan/action/enableScanners/", ids="40018", scanPolicyName=policy)
                    await call("/JSON/ascan/action/setScannerAttackStrength/", id="40018", attackStrength="LOW", scanPolicyName=policy)
                    await call("/JSON/ascan/action/setOptionMaxScanDurationInMins/", Integer=2)
                    await call("/JSON/ascan/action/setOptionMaxRuleDurationInMins/", Integer=1)
                    await call("/JSON/ascan/action/setOptionThreadPerHost/", Integer=1)
                    response = await call("/JSON/ascan/action/scan/", url=seeds[0], recurse="true", inScopeOnly="true",
                                          scanPolicyName=policy, contextId=context.get("contextId"), method="GET")
                    active_id = str(response.get("scan", ""))
                    if not active_id.isdigit():
                        raise RuntimeError("The SQL injection scanner did not return a scan identifier.")
                    active_ids.append(active_id)
                    for _ in range(SQL_POLLS):
                        response = await call("/JSON/ascan/view/status/", scanId=active_id)
                        percentage = max(0, min(100, int(response.get("status", 0))))
                        progress("sqli", 55 + round(percentage * .25), {"discovered_endpoints": discovered, "sql_percent": percentage})
                        if percentage >= 100:
                            break
                        await asyncio.sleep(POLL_SECONDS)
                    else:
                        raise RuntimeError("SQL injection checks exceeded their time limit. Results are incomplete.")
                    active_finished = True
                    tools["sqli"]["status"] = "complete"
                except Exception:
                    tools["sqli"]["status"] = "failed"
                    progress("sqli", 55, {})
                    raise
            if passive_enabled:
                tools["zap"]["status"] = "running"
            for _ in range(PASSIVE_POLLS):
                state = await call("/JSON/pscan/view/recordsToScan/")
                remaining = max(0, int(state.get("recordsToScan", 0)))
                progress("passive", 85 if remaining else 90, {"passive_records_remaining": remaining,
                         "discovered_endpoints": discovered, "spider_status": "complete"})
                if remaining == 0:
                    break
                await asyncio.sleep(POLL_SECONDS)
            else:
                raise RuntimeError("Passive analysis did not finish within its two-minute limit. This assessment is incomplete.")
            alerts: list[dict] = []
            # Paginate observations instead of silently dropping everything above 1,000.
            for start in range(0, 10000, 500):
                payload = await call("/JSON/core/view/alerts/", start=start, count=500)
                batch = payload.get("alerts", [])
                if not isinstance(batch, list):
                    raise RuntimeError("OWASP ZAP returned invalid observation data.")
                alerts.extend(item for item in batch if isinstance(item, dict) and url_in_scope(str(item.get("url") or ""), target))
                progress("save", 95, {"discovered_endpoints": discovered, "alerts_returned": len(alerts)})
                if len(batch) < 500:
                    break
            else:
                raise RuntimeError("The observation limit was reached. Narrow the target scope and run a new assessment.")
            if passive_enabled:
                tools["zap"] = {"status": "complete", "findings": sum(str(item.get("pluginId")) != "40018" for item in alerts)}
            else:
                alerts = []
            tools["sqli"]["findings"] = sum(str(item.get("pluginId")) == "40018" for item in alerts)
            return {"alerts": [*alerts, *extra_alerts], "discovered_endpoints": discovered, "spider_status": "complete",
                    "passive_records_remaining": 0, "active_scan_status": "complete" if configuration.get("active_scan") else "not_requested",
                    "tool_results": tools, "network_ports": network_ports}
        finally:
            if not active_finished:
                for active_id in active_ids:
                    try:
                        await call("/JSON/ascan/action/stop/", scanId=active_id)
                    except Exception:
                        pass
            if not crawl_finished:
                for spider_id in spiders:
                    try:
                        await call("/JSON/spider/action/stop/", scanId=spider_id)
                    except Exception:
                        pass
