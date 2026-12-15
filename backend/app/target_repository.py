"""Single-target repository binding and bounded GitHub context retrieval."""
from __future__ import annotations

import base64
import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import quote, unquote, urlsplit

import httpx


CONFIG_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "target_context", "repository.json")
EXPECTED_GITHUB_BINDING = ("Cevastien", "contnental-gym", "main")
MAX_TREE_FILES = 240
MAX_CONTEXT_FILES = 32
MAX_CONTEXT_FILE_BYTES = 32_000
MAX_CONTEXT_TOTAL_CHARS = 72_000
MAX_IMPORT_DEPTH = 2
IGNORED_DIRS = {"node_modules", ".next", "dist", "build", "out", "coverage", ".git", ".turbo", "vendor"}
SECRET_NAMES = {".env", ".env.local", ".env.production", ".npmrc", "credentials.json", "service-account.json"}
LOCKFILES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "poetry.lock", "pipfile.lock", "cargo.lock", "composer.lock"}
BINARY_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".mov", ".webm", ".mp3", ".wav", ".pdf", ".zip", ".gz", ".7z", ".tar", ".exe", ".dll", ".so", ".bin", ".wasm", ".jar", ".db", ".sqlite", ".psd", ".map"}
SECRET_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".asc", ".der"}
MAX_TREE_DEPTH = 3

def redact_repository_source(value: str) -> str:
    """Redact common secret assignments and credentials in source before it reaches Groq."""
    value = re.sub(r"(?im)^\s*([A-Z0-9_]*(?:API_KEY|ACCESS_TOKEN|TOKEN|CLIENT_SECRET|PASSWORD|PRIVATE_KEY|SECRET)[A-Z0-9_]*)\s*[:=]\s*[^\r\n]+", r"\1=[REDACTED]", value)
    value = re.sub(r"(?i)([\"']?[\w.-]*(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|private[_-]?key|token|secret)[\w.-]*[\"']?\s*[:=]\s*[\"'])[^\"'\r\n]*([\"'])", r"\1[REDACTED]\2", value)
    value = re.sub(r"(?i)gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}", "[REDACTED_GITHUB_TOKEN]", value)
    value = re.sub(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/-]{16,}", r"\1[REDACTED_TOKEN]", value)
    value = re.sub(r"(?i)\bsk-[A-Za-z0-9_-]{16,}", "[REDACTED_API_KEY]", value)
    value = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", "[REDACTED_PRIVATE_KEY]", value)
    value = re.sub(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", "[REDACTED_EMAIL]", value, flags=re.I)
    return value


def repository_config() -> dict:
    with open(CONFIG_PATH, encoding="utf-8") as stream:
        config = json.load(stream)
    github = config.get("github") if isinstance(config, dict) else None
    if not isinstance(github, dict):
        raise ValueError("The approved GitHub repository binding is missing.")
    binding = (str(github.get("owner", "")).strip(), str(github.get("repository", "")).strip(),
               str(github.get("branch", "")).strip())
    if tuple(value.casefold() for value in binding) != tuple(value.casefold() for value in EXPECTED_GITHUB_BINDING):
        raise ValueError("Configured GitHub identity does not match the approved Contnental repository.")
    configured = (
        os.getenv("TARGET_GITHUB_OWNER", EXPECTED_GITHUB_BINDING[0]).strip(),
        os.getenv("TARGET_GITHUB_REPOSITORY", EXPECTED_GITHUB_BINDING[1]).strip(),
        os.getenv("TARGET_GITHUB_BRANCH", EXPECTED_GITHUB_BINDING[2]).strip(),
    )
    if tuple(value.casefold() for value in configured) != tuple(value.casefold() for value in EXPECTED_GITHUB_BINDING):
        raise ValueError("Configured GitHub identity does not match the approved Contnental repository.")
    return config


def approved_domains(config: dict | None = None) -> set[str]:
    """Return only the deployment hosts approved by the pinned repo config.

    Do not allow a stale service-level environment override to widen or redirect
    target scope independently of the repository binding. The repository config
    is versioned with that binding and is the source of truth for accepted hosts.
    """
    config = config or repository_config()
    domains = config.get("approved_domains", [])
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
    host, path = parsed
    if host not in approved_domains(config):
        return False, "UNVERIFIED repository"
    # Compiled assets are shared deployment outputs rather than user-facing routes.
    # The approved host is the scope boundary for them; path-level route scope does
    # not map reliably to hashed static URLs.
    if _is_static_artifact(path):
        return True, "Matched"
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
    normalized = path.removeprefix("src/")
    if normalized.startswith("app/") and re.search(r"(?:^|/)(?:page|route)\.(?:tsx?|jsx?)$", normalized):
        parts = normalized.split("/")[:-1]
        visible = [re.sub(r"^\(\.{1,3}\)", "", part) for part in parts[1:]
                   if not (part.startswith("(") and part.endswith(")")) and not part.startswith("@")]
        route = "/" + "/".join(visible)
        return route.rstrip("/") or "/"
    if normalized.startswith("pages/") and re.search(r"\.(?:tsx?|jsx?)$", normalized):
        relative = re.sub(r"\.(?:tsx?|jsx?)$", "", normalized[len("pages/"):])
        if relative in {"_app", "_document", "_error"}:
            return None
        if relative.startswith("api/"):
            return "/api/" + "/".join(part for part in relative[len("api/"):].split("/") if part != "index")
        visible = [part for part in relative.split("/") if part != "index"]
        return "/" + "/".join(visible)
    return None


def _route_matches(template: str, endpoint: str) -> bool:
    left = [part for part in template.strip("/").split("/") if part]
    right = [part for part in endpoint.strip("/").split("/") if part]
    index = 0
    for part in left:
        if part.startswith("[[...") and part.endswith("]]" ):
            return True
        if part.startswith("[...") and part.endswith("]"):
            return index < len(right)
        if index >= len(right) or (not (part.startswith("[") and part.endswith("]")) and part != right[index]):
            return False
        index += 1
    return index == len(right)


def _is_lockfile(path: str) -> bool:
    return os.path.basename(path).casefold() in LOCKFILES


def _is_context_text_file(path: str) -> bool:
    if _ignored_repo_path(path) or _is_lockfile(path) or os.path.splitext(path)[1].casefold() in SECRET_SUFFIXES:
        return False
    suffix = os.path.splitext(path)[1].casefold()
    return suffix not in BINARY_SUFFIXES


def _is_static_artifact(path: str) -> bool:
    normalized = path.casefold()
    suffix = os.path.splitext(normalized)[1]
    return "/_next/static/" in normalized or suffix in {".js", ".mjs", ".cjs", ".css", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".map"}


def _number_source(source: str) -> str:
    return "\n".join(f"{number}: {line}" for number, line in enumerate(source.splitlines(), 1))


def _candidate_priority(path: str, route_paths: set[str], config_paths: set[str], middleware_paths: set[str]) -> tuple[int, int, str]:
    if path in route_paths:
        return (0, path.count("/"), path)
    if path in middleware_paths:
        return (1, path.count("/"), path)
    if path in config_paths:
        return (2, path.count("/"), path)
    normalized = path.casefold()
    if any(token in normalized for token in ("layout.", "_app.", "_document.", "auth", "session", "server", "api/", "routing", "route-config", "global.css")):
        return (3, path.count("/"), path)
    return (4, path.count("/"), path)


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


async def build_repository_context(url: str, target: dict | None = None, *, github_token: str | None = None,
                                  branch: str | None = None, pinned_commit_sha: str | None = None) -> dict:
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

    owner, name, configured_branch = repo["owner"], repo["repository"], repo["branch"]
    expected_identity = f"{owner}/{name}"
    metadata["repository_identity"] = expected_identity
    if not github_token:
        return {**metadata, "repository_status": "UNVERIFIED repository", "context_status": "UNVERIFIED", "matching_source_found": False,
                "context_error": "Connect a GitHub account with access to the configured repository before requesting source evidence."}
    if branch and branch != configured_branch:
        return {**metadata, "repository_status": "UNVERIFIED repository", "context_status": "UNVERIFIED", "matching_source_found": False,
                "context_error": "The connected GitHub branch does not match the configured Contnental branch."}
    if pinned_commit_sha and (len(pinned_commit_sha) != 40 or any(char not in "0123456789abcdefABCDEF" for char in pinned_commit_sha)):
        return {**metadata, "repository_status": "UNVERIFIED repository", "context_status": "UNVERIFIED", "matching_source_found": False,
                "context_error": "The saved GitHub commit SHA is invalid; reconnect GitHub to refresh the repository binding."}
    from .github_oauth import github_headers
    headers = github_headers(github_token)
    api_base = f"https://api.github.com/repos/{quote(owner)}/{quote(name)}"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(12, connect=5), follow_redirects=False, headers=headers) as client:
            repo_response = await client.get(api_base)
            if repo_response.status_code in {401, 403, 404}:
                raise PermissionError("The connected GitHub account cannot access the configured repository.")
            repo_response.raise_for_status()
            if str(repo_response.json().get("full_name", "")).casefold() != expected_identity.casefold():
                raise PermissionError("GitHub returned a repository outside the configured Contnental identity.")
            if pinned_commit_sha:
                commit_response = await client.get(f"{api_base}/git/commits/{quote(pinned_commit_sha, safe='')}")
                if commit_response.status_code in {401, 403, 404}:
                    raise PermissionError("The saved GitHub commit is no longer accessible to this account.")
                commit_response.raise_for_status()
                commit = pinned_commit_sha
            else:
                branch_response = await client.get(f"{api_base}/branches/{quote(branch or configured_branch, safe='')}")
                if branch_response.status_code in {401, 403, 404}:
                    raise PermissionError("The configured GitHub branch is unavailable to this account.")
                branch_response.raise_for_status()
                commit = str(branch_response.json()["commit"]["sha"])
            tree_response = await client.get(f"{api_base}/git/trees/{commit}", params={"recursive": "1"})
            tree_response.raise_for_status()
            tree_data = tree_response.json()
            all_entries = [item for item in tree_data.get("tree", []) if item.get("type") == "blob" and isinstance(item.get("path"), str)
                           and _is_context_text_file(item["path"])]
            if tree_data.get("truncated") or len(all_entries) > 20_000:
                raise ValueError("The repository tree exceeds the supported context limit.")
            entries = all_entries
            paths = {item["path"] for item in entries}
            endpoint_path = unquote(host_and_path[1]).split("?", 1)[0]
            endpoint_path = "/" + endpoint_path.strip("/") if endpoint_path.strip("/") else "/"
            static_artifact = _is_static_artifact(endpoint_path)
            route_candidates = [] if static_artifact else [
                (route, path) for path in paths
                if (route := _route_from_page(path)) is not None and _route_matches(route, endpoint_path)
            ]
            route_candidates.sort(key=lambda item: (
                sum(part.startswith("[") for part in item[0].split("/")),
                -len(item[0]), item[1],
            ))
            selected_route = route_candidates[0][0] if route_candidates else ""
            route_files = {path for route, path in route_candidates if route == selected_route}
            fixed_names = {"package.json", "tsconfig.json", "vercel.json", "README.md", "AGENTS.md", "ARCHITECTURE.md", "SECURITY.md"}
            config_paths = {path for path in paths if os.path.basename(path) in fixed_names or
                            re.fullmatch(r"(?:next|vite)\.config\.[^/]+", os.path.basename(path))}
            middleware_paths = {path for path in paths if os.path.basename(path).startswith(("middleware.", "proxy."))}
            global_sources = {path for path in paths if
                              os.path.basename(path) in {"layout.tsx", "layout.ts", "layout.jsx", "layout.js", "_app.tsx", "_app.js", "_document.tsx", "_document.js", "globals.css", "global.css"}
                              or any(part.casefold() in {"auth", "authentication", "session", "server", "api"} for part in path.split("/"))}
            # Co-located route modules often implement the actual request handling.
            for route, path in route_candidates:
                if route == selected_route:
                    route_dir = os.path.dirname(path)
                    route_files.update(candidate for candidate in paths if os.path.dirname(candidate) == route_dir
                                       and os.path.splitext(candidate)[1].casefold() in {".ts", ".tsx", ".js", ".jsx"})
            important = set(route_files | config_paths | middleware_paths | global_sources)
            priority = sorted(important, key=lambda path: _candidate_priority(path, route_files, config_paths, middleware_paths))
            important = set(priority[:MAX_CONTEXT_FILES])

            file_entries = {item["path"]: item for item in entries}
            sources: dict[str, str] = {}

            async def fetch_source(path: str) -> str | None:
                item = file_entries.get(path)
                size = item.get("size") if item else None
                if not item or _ignored_repo_path(path) or not isinstance(size, int) or size > MAX_CONTEXT_FILE_BYTES:
                    return None
                response = await client.get(f"{api_base}/contents/{quote(path, safe='/')}", params={"ref": commit})
                response.raise_for_status()
                payload = response.json()
                encoded = payload.get("content", "")
                if not isinstance(encoded, str):
                    return None
                content = base64.b64decode(encoded, validate=False).decode("utf-8", errors="replace")[:MAX_CONTEXT_FILE_BYTES]
                return redact_repository_source(content)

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

            priority.extend(sorted(set(sources) - set(priority)))

            total_chars = 0
            bounded_sources = {}
            source_truncated = False
            for path in priority:
                if path not in sources:
                    continue
                source = sources[path]
                remaining = MAX_CONTEXT_TOTAL_CHARS - total_chars
                if remaining <= 0:
                    source_truncated = True
                    break
                bounded = source[:remaining]
                if len(source) > remaining:
                    source_truncated = True
                    if "\n" in bounded:
                        bounded = bounded.rsplit("\n", 1)[0]
                bounded_sources[path] = bounded
                total_chars += len(bounded_sources[path])

            tree_set = set()
            for path in paths:
                parts = path.split("/")
                if len(parts) <= MAX_TREE_DEPTH:
                    tree_set.add(path)
                else:
                    tree_set.add("/".join(parts[:MAX_TREE_DEPTH]) + "/")
            tree_candidates = sorted(tree_set)
            tree_top = tree_candidates[:MAX_TREE_FILES]
            tree_top_truncated = len(tree_candidates) > len(tree_top)
            numbered_sources = {path: _number_source(content) for path, content in bounded_sources.items()}
            config_files = {path: numbered_sources[path] for path in config_paths if path in numbered_sources}
            guides = {path: numbered_sources[path] for path in config_paths if os.path.basename(path) in {"README.md", "AGENTS.md", "ARCHITECTURE.md", "SECURITY.md"} and path in numbered_sources}
            header_files = {path: numbered_sources[path] for path in middleware_paths | {path for path in config_paths if os.path.basename(path).startswith(("next.config.", "vite.config.")) or os.path.basename(path) == "vercel.json"} if path in numbered_sources}
            numbered_route_files = {path: numbered_sources[path] for path in route_files if path in numbered_sources}
            shared_source_files = {path: numbered_sources[path] for path in global_sources if path in numbered_sources and path not in route_files}
            context_supports_fix = bool(route_files & bounded_sources.keys()) or bool(header_files) or bool(config_files)
            route_source_found = bool(route_files & bounded_sources.keys())
            status = "MATCHED" if route_source_found else "PARTIAL"
            context_error = "" if route_source_found else (
                "This URL is a generated static asset, so there is no application source file with this asset filename."
                if static_artifact else "No direct route/page source matched this URL."
            )
            if not route_source_found:
                if numbered_sources:
                    context_error += " Related repository configuration/shared files were fetched and are listed in the context."
                else:
                    context_error += " No relevant text configuration or source files could be fetched from the pinned repository tree; the behavior may be controlled outside the application repository."
            return {
                **metadata, "source_commit": commit, "context_status": status, "repository_status": "Matched",
                "context_supports_fix": context_supports_fix, "matching_source_found": route_source_found,
                "static_artifact": static_artifact, "route": selected_route or endpoint_path,
                "repository_file_paths": sorted(paths),
                "tree_top_levels": tree_top, "tree_truncated": tree_top_truncated,
                "config_deployment_files": config_files, "repo_guides": guides,
                "matching_source_files": numbered_route_files,
                "shared_source_files": shared_source_files,
                "related_import_files": {path: numbered_sources[path] for path in numbered_sources if path not in route_files and path not in global_sources and path not in config_paths and path not in middleware_paths},
                "middleware_and_header_files": header_files,
                "context_files": numbered_sources,
                "context_budget": {"max_files": MAX_CONTEXT_FILES, "files_included": len(numbered_sources),
                                   "max_file_bytes": MAX_CONTEXT_FILE_BYTES, "max_total_chars": MAX_CONTEXT_TOTAL_CHARS,
                                   "chars_included": total_chars, "import_depth": MAX_IMPORT_DEPTH,
                                   "context_truncated": source_truncated or len(priority) > len(numbered_sources) or total_chars >= MAX_CONTEXT_TOTAL_CHARS},
                "context_error": context_error,
            }
    except (httpx.HTTPError, KeyError, TypeError, ValueError, json.JSONDecodeError, PermissionError) as exc:
        return {**metadata, "repository_status": "UNVERIFIED repository", "context_status": "UNVERIFIED", "matching_source_found": False,
                "context_error": f"GitHub source context could not be retrieved ({type(exc).__name__})."}


def _ignored_repo_path(path: str) -> bool:
    parts = path.replace("\\", "/").split("/")
    return any(part in IGNORED_DIRS for part in parts) or any(
        part in SECRET_NAMES or part.startswith(".env.") for part in parts
    )

