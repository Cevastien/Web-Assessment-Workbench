"""Small, scoped directory discovery; responses are observations, not vulnerabilities."""
import asyncio
import re
import uuid
from difflib import SequenceMatcher
from urllib.parse import urlsplit, urlunsplit

import httpx

PATHS = (
    "admin/", "administrator/", "login", "dashboard/", "api/", "api/docs",
    "swagger/", "swagger.json", "openapi.json", "robots.txt", "sitemap.xml",
    ".well-known/security.txt", ".env", ".git/HEAD", "config/", "backup/",
    "backups/", "uploads/", "assets/", "static/", "debug/", "server-status",
    "health", "status", "test/", "staging/", "wp-admin/", "wp-login.php",
    "phpinfo.php", "README.md", "package.json", "web.config",
)
MAX_REQUESTS = 40
MAX_BODY = 32768
REQUEST_DELAY = .2


def signature(status: int, body: str, path: str) -> tuple[int, str]:
    text = body.replace(path, "<path>").replace(path.lstrip("/"), "<path>")
    text = re.sub(r"[0-9a-f]{8,}|\d+", "<value>", text, flags=re.I)
    return status, re.sub(r"\s+", " ", text).strip()[:4096]


def wildcard_match(candidate, baselines):
    for baseline in baselines:
        if candidate[0] != baseline[0]:
            continue
        # A generic access-denied page never establishes an exposed resource.
        if candidate[0] in {401, 403} or candidate[1] == baseline[1]:
            return True
        if SequenceMatcher(None, candidate[1], baseline[1], autojunk=True).ratio() >= .9:
            return True
    return False


async def discover_directories(target, checkpoint, *, transport=None) -> dict:
    from .main import url_in_scope, validate_public_http_url

    seeds = []
    for value in target.in_scope:
        parsed = urlsplit(validate_public_http_url(value))
        base = urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/") + "/", "", ""))
        if base not in seeds and url_in_scope(base, target):
            seeds.append(base)
    seeds = seeds[:3]
    if not seeds:
        raise RuntimeError("Directory discovery requires an approved scope path.")
    requested = errors = 0
    observations = []
    async with httpx.AsyncClient(timeout=httpx.Timeout(5, connect=3), follow_redirects=False,
                                 trust_env=False, transport=transport, headers={"User-Agent": "Pentest-Workbench/Directory-Discovery"}) as client:
        async def probe(url):
            nonlocal requested
            checkpoint(requested, len(observations))
            if requested >= MAX_REQUESTS or not url_in_scope(url, target):
                return None
            validate_public_http_url(url)
            requested += 1
            await asyncio.sleep(REQUEST_DELAY)
            # Bound reads even for large files; never persist response bodies or secrets.
            async with client.stream("GET", url) as response:
                body = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=4096):
                    body.extend(chunk[:MAX_BODY - len(body)])
                    if len(body) >= MAX_BODY:
                        break
                result = signature(response.status_code, body.decode("utf-8", errors="replace"), urlsplit(url).path)
            checkpoint(requested, len(observations))
            return result

        async with asyncio.timeout(45):
            baselines = {}
            for base in seeds:
                controls = []
                for _ in range(2):
                    url = base + "workbench-missing-" + uuid.uuid4().hex
                    result = await probe(url)
                    if result is not None:
                        controls.append(result)
                if len(controls) != 2:
                    raise RuntimeError("Directory discovery could not calibrate missing-page responses within the approved scope.")
                baselines[base] = controls
            candidates = list(dict.fromkeys(base + path for path in PATHS for base in seeds))
            for url in candidates:
                if requested >= MAX_REQUESTS:
                    break
                try:
                    result = await probe(url)
                except httpx.HTTPError:
                    errors += 1
                    continue
                if result is None or result[0] not in {200, 201, 202, 204, 301, 302, 303, 307, 308, 401, 403}:
                    continue
                base = max((base for base in seeds if url.startswith(base)), key=len)
                if wildcard_match(result, baselines[base]):
                    continue
                path = urlsplit(url).path
                observations.append({
                    "alert": f"Path discovered: {path} [{result[0]}]", "name": "Directory discovery",
                    "url": url, "risk": "Informational", "pluginId": "dir-discovery", "method": "GET",
                    "evidence": f"HTTP {result[0]} on a bounded GET request. Two random missing-path responses were compared; redirects were not followed. No response body retained.",
                    "description": "A distinct response was observed for a common path. A successful, redirected or forbidden response alone does not prove sensitive content exposure or a vulnerability.",
                    "solution": "Review the response and access controls with an authorized account. Remove unintended files from the web root and restrict administrative paths. Record evidence before changing severity.",
                })
    if errors:
        raise RuntimeError(f"Directory discovery had {errors} failed requests; coverage is incomplete.")
    checkpoint(requested, len(observations))
    return {"alerts": observations, "requests": requested, "scope_paths": len(seeds), "limit": MAX_REQUESTS}
