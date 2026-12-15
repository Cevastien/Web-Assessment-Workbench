"""Single-target repository binding and bounded GitHub context retrieval."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import httpx


CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "target_context", "repository.json")
MAX_TREE_FILES = 240
MAX_CONTEXT_FILES = 16
MAX_CONTEXT_FILE_BYTES = 32_000
MAX_CONTEXT_TOTAL_CHARS = 72_000
MAX_IMPORT_DEPTH = 2


def repository_config() -> dict:
    with open(CONFIG_PATH, encoding="utf-8") as stream:
        config = json.load(stream)
    expected = ("earljonas", "contnental-gym", "main")
    configured = (
        os.getenv("TARGET_GITHUB_OWNER", expected[0]).strip(),
        os.getenv("TARGET_GITHUB_REPOSITORY", expected[1]).strip(),
        os.getenv("TARGET_GITHUB_BRANCH", expected[2]).strip(),
    )
    if configured != expected:
        raise ValueError("Configured GitHub identity does not match the approved Contnental repository.")
    return config


def approved_domains(config: dict | None = None) -> set[str]:
    config = config or repository_config()
    configured = os.getenv("TARGET_APPROVED_DOMAINS")
    domains = configured.split(",") if configured is not None else config.get("approved_domains", [])
    return {str(value).strip().lower().rstrip(".") for value in domains if str(value).strip()}


def domain_environment(host: str, config: dict | None = None) -> str:
    config = config or repository_config()
    host = host.lower().rstrip(".")
    if host == str(config.get("production_domain", "")).lower():
        return "production"
    return "preview" if host in approved_domains(config) else "unapproved"


def normalize_host_url(url: str) -> tuple[str, str] | None:
    try:
        parsed = urlsplit(url.strip())
        if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password:
            return None
        if parsed.port not in (None, 443):
            return None
        host = parsed.hostname.lower().rstrip(".")
        return host, parsed.path or "/"
    except ValueError:
        return None


def target_url_matches(url: str, target: dict | None = None) -> tuple[bool, str]:
    try:
        config = repository_config()
    except (OSError, ValueError, json.JSONDecodeError):
        return False, "UNVERIFIED repository"
    parsed = normalize_host_url(url)
    if not parsed:
        return False, "UNVERIFIED repository"
    host, _path = parsed
    if host not in approved_domains(config):
        return False, "UNVERIFIED repository"
    if target:
        try:
            root_host = normalize_host_url(str(target.get("url", "")))
            if not root_host or root_host[0] != host:
                return False, "UNVERIFIED repository"
            path_url = urlsplit(url)
            for blocked in target.get("out_of_scope", []) or []:
                blocked_parsed = urlsplit(str(blocked))
                if blocked_parsed.hostname and blocked_parsed.hostname.lower().rstrip(".") == host:
                    blocked_path = (blocked_parsed.path or "/").rstrip("/") or "/"
                    candidate_path = (path_url.path or "/").rstrip("/") or "/"
                    if candidate_path == blocked_path or candidate_path.startswith(blocked_path.rstrip("/") + "/"):
                        return False, "UNVERIFIED repository"
            in_scope = target.get("in_scope", []) or []
            if in_scope:
                candidate_path = (path_url.path or "/").rstrip("/") or "/"
                if not any(
                    urlsplit(str(item)).hostname
                    and urlsplit(str(item)).hostname.lower().rstrip(".") == host
                    and (candidate_path == ((urlsplit(str(item)).path or "/").rstrip("/") or "/")
                         or (urlsplit(str(item)).path or "/") == "/"
                         or candidate_path.startswith((urlsplit(str(item)).path or "/").rstrip("/") + "/"))
                    for item in in_scope
                ):
                    return False, "UNVERIFIED repository"
        except (TypeError, ValueError):
            return False, "UNVERIFIED repository"
    return True, "Matched"


def _route_from_page(path: str) -> str | None:
    if not path.startswith("app/") or not re.search(r"(?:^|/)(?:page|route)\.(?:tsx?|jsx?)$", path):
        return None
    parts = path.split("/")[:-1]
    visible = [part for part in parts[1:] if not (part.startswith("(") and part.endswith(")"))]
    route = "/" + "/".join(visible)
    return route.rstrip("/") or "/"


def _route_matches(template: str, endpoint: str) -> bool:
    left = [part for part in template.strip("/").split("/") if part]
    right = [part for part in endpoint.strip("/").split("/") if part]
    if len(left) != len(right):
        return False
    return all((a.startswith("[") and a.endswith("]")) or a == b for a, b in zip(left, right))


def _resolve_import(import_name: str, importer: str, paths: set[str]) -> str | None:
    if import_name.startswith("@/"):
        base = import_name[2:]
    elif import_name.startswith("."):
        base = os.path.normpath(os.path.join(os.path.dirname(importer), import_name)).replace("\\", "/")
    else:
        return None
    candidates = [base, *(base + ext for ext in (".tsx", ".ts", ".jsx", ".js", ".json"))]
    candidates.extend(base + "/index" + ext for ext in (".tsx", ".ts", ".jsx", ".js"))
    return next((path for path in candidates if path in paths), None)


async def build_repository_context(url: str, target: dict | None = None) -> dict:
    """Fetch a bounded, commit-pinned source bundle; failures stay explicitly unverified."""
    try:
        config = repository_config()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {
            "repository": "Contnental Fitness Gym",
            "target_url": url,
            "scan_timestamp": datetime.now(timezone.utc).isoformat(),
            "deployment_environment": "unverified",
            "repository_status": "UNVERIFIED repository",
            "context_status": "UNVERIFIED",
            "matching_source_found": False,
            "context_error": f"The approved repository configuration could not be read ({type(exc).__name__}).",
        }
    matched, binding_status = target_url_matches(url, target)
    host_and_path = normalize_host_url(url)
    repo = config["github"]
    metadata = {
        "repository": config["display_name"],
        "repository_identity": f"{repo['owner']}/{repo['repository']}",
        "branch": repo["branch"],
        "target_url": url,
        "scan_timestamp": datetime.now(timezone.utc).isoformat(),
        "deployment_environment": domain_environment(host_and_path[0], config) if host_and_path else "unverified",
        "repository_status": binding_status,
    }
    if not matched or not host_and_path:
        return {**metadata, "context_status": "UNVERIFIED", "context_error": "The ZAP URL is outside the approved Contnental domain or registered scope."}

    owner, name, branch = repo["owner"], repo["repository"], repo["branch"]
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "Web-Assessment-Workbench"}
    github_token = os.getenv("GITHUB_TOKEN", "").strip()
    if github_token:
        headers["Authorization"] = "Bearer " + github_token
    api_base = f"https://api.github.com/repos/{quote(owner)}/{quote(name)}"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(12, connect=5), follow_redirects=False, headers=headers) as client:
            branch_response = await client.get(f"{api_base}/branches/{quote(branch, safe='')}")
            branch_response.raise_for_status()
            branch_data = branch_response.json()
            commit = str(branch_data["commit"]["sha"])
            tree_response = await client.get(f"{api_base}/git/trees/{commit}", params={"recursive": "1"})
            tree_response.raise_for_status()
            tree_data = tree_response.json()
            entries = [item for item in tree_data.get("tree", []) if item.get("type") == "blob" and isinstance(item.get("path"), str)]
            if tree_data.get("truncated") or len(entries) > 20_000:
                raise ValueError("The repository tree exceeds the supported context limit.")
            paths = {item["path"] for item in entries}
            endpoint_path = host_and_path[1]
            pages = [(route, path) for path in paths if (route := _route_from_page(path)) is not None and _route_matches(route, endpoint_path)]
            pages.sort(key=lambda item: (sum(not (p.startswith("[") and p.endswith("]")) for p in item[0].split("/")), len(item[1])), reverse=True)
            if not pages:
                return {**metadata, "source_commit": commit, "context_status": "PARTIAL", "route": endpoint_path,
                        "matching_source_found": False, "context_error": "No route source in the bound repository matches this endpoint."}
            selected_route, page_file = pages[0]
            route_dir = os.path.dirname(page_file)
            route_files = {page_file}
            for path in paths:
                if os.path.dirname(path) == route_dir and path.endswith((".ts", ".tsx", ".js", ".jsx")) and os.path.basename(path) not in {"page.tsx", "page.ts", "route.ts", "route.tsx"}:
                    route_files.add(path)
            fixed_candidates = {
                "package.json", "vercel.json", "next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs",
                "vite.config.js", "vite.config.ts", "vite.config.mjs", "vite.config.cjs", "middleware.ts", "middleware.js",
                "README.md", "AGENTS.md", "ARCHITECTURE.md", "SECURITY.md",
            }
            root_files = fixed_candidates & paths
            middlewares = {path for path in paths if os.path.basename(path) in {"middleware.ts", "middleware.js", "middleware.mjs", "middleware.tsx"}}
            important = route_files | root_files | middlewares
            if len(important) > MAX_CONTEXT_FILES:
                ordered = [page_file, *sorted(route_files - {page_file}), *sorted(middlewares), *sorted(root_files)]
                important = set(ordered[:MAX_CONTEXT_FILES])

            file_entries = {item["path"]: item for item in entries}
            sources: dict[str, str] = {}

            async def fetch_source(path: str) -> str | None:
                item = file_entries.get(path)
                size = item.get("size") if item else None
                if not item or not isinstance(size, int) or size > MAX_CONTEXT_FILE_BYTES:
                    return None
                raw_url = f"https://raw.githubusercontent.com/{quote(owner)}/{quote(name)}/{commit}/{quote(path, safe='/')}"
                response = await client.get(raw_url)
                response.raise_for_status()
                content = response.text[:MAX_CONTEXT_FILE_BYTES]
                return content

            for path in sorted(important):
                try:
                    text = await fetch_source(path)
                except httpx.HTTPError:
                    raise
                if text is not None:
                    sources[path] = text

            import_pattern = re.compile(r"(?:from|import)\s*[\(]?\s*[\"']([^\"']+)[\"']")
            frontier = set(sources)
            for _depth in range(MAX_IMPORT_DEPTH):
                next_files = set()
                for importer in frontier:
                    source = sources.get(importer, "")
                    for import_name in import_pattern.findall(source):
                        resolved = _resolve_import(import_name, importer, paths)
                        if resolved and resolved not in sources and resolved not in next_files:
                            next_files.add(resolved)
                slots = max(0, MAX_CONTEXT_FILES - len(sources))
                next_files = set(sorted(next_files)[:slots])
                for path in next_files:
                    text = await fetch_source(path)
                    if text is not None:
                        sources[path] = text
                frontier = next_files
                if not frontier:
                    break

            total_chars = 0
            bounded_sources = {}
            for path, source in sources.items():
                remaining = MAX_CONTEXT_TOTAL_CHARS - total_chars
                if remaining <= 0:
                    break
                bounded_sources[path] = source[:remaining]
                total_chars += len(bounded_sources[path])

            tree_top = sorted(path + ("/" if any(p.startswith(path + "/") for p in paths) else "")
                              for path in paths if path.count("/") <= 2)
            def section(prefixes: tuple[str, ...], exact: set[str] | None = None) -> dict:
                return {path: content for path, content in bounded_sources.items()
                        if (exact is not None and path in exact) or path.startswith(prefixes)}
            config_files = {path: bounded_sources[path] for path in fixed_candidates if path in bounded_sources and path in root_files}
            guides = {path: bounded_sources[path] for path in ("README.md", "AGENTS.md", "ARCHITECTURE.md", "SECURITY.md") if path in bounded_sources}
            header_files = {path: content for path, content in bounded_sources.items() if os.path.basename(path).startswith("middleware.") or path in {"next.config.js", "next.config.mjs", "next.config.ts", "next.config.cjs", "vercel.json"}}
            return {
                **metadata, "source_commit": commit, "context_status": "MATCHED", "repository_status": "Matched",
                "matching_source_found": True, "route": selected_route, "tree_top_levels": tree_top,
                "config_deployment_files": config_files, "repo_guides": guides,
                "matching_source_files": {path: bounded_sources[path] for path in route_files if path in bounded_sources},
                "related_import_files": {path: content for path, content in bounded_sources.items() if path not in route_files and path not in root_files and path not in middlewares},
                "middleware_and_header_files": header_files,
            }
    except (httpx.HTTPError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        return {**metadata, "context_status": "UNVERIFIED", "matching_source_found": False,
                "context_error": f"GitHub source context could not be retrieved ({type(exc).__name__})."}

