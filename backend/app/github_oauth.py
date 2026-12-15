"""Server-side helpers for securely storing a user's GitHub OAuth token."""
from __future__ import annotations

import base64
import hashlib
import os
from urllib.parse import quote

import httpx
from cryptography.fernet import Fernet, InvalidToken


def _cipher() -> Fernet:
    secret = os.getenv("AUTH_SESSION_SECRET", "")
    if len(secret) < 32:
        raise RuntimeError("AUTH_SESSION_SECRET must be configured before storing GitHub credentials.")
    key = base64.urlsafe_b64encode(hashlib.sha256(("workbench-github-token:" + secret).encode()).digest())
    return Fernet(key)


def encrypt_github_token(token: str) -> str:
    if not token or len(token) > 2048:
        raise ValueError("GitHub returned an invalid access token.")
    return _cipher().encrypt(token.encode()).decode()


def decrypt_github_token(encrypted_token: str) -> str:
    try:
        return _cipher().decrypt(encrypted_token.encode()).decode()
    except (InvalidToken, UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError("The stored GitHub connection cannot be decrypted. Reconnect GitHub.") from exc


def github_headers(token: str) -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "User-Agent": "Web-Assessment-Workbench",
        "X-GitHub-Api-Version": "2022-11-28",
    }


async def github_identity(token: str) -> dict:
    """Return verified GitHub account identity; never expose the access token."""
    async with httpx.AsyncClient(timeout=httpx.Timeout(12, connect=5), follow_redirects=False) as client:
        response = await client.get("https://api.github.com/user", headers=github_headers(token))
        if response.status_code in {401, 403}:
            raise PermissionError("GitHub rejected this account's authorization.")
        response.raise_for_status()
        user = response.json()
        login = str(user.get("login") or "").strip()
        user_id = user.get("id")
        if not login or not isinstance(user_id, int):
            raise ValueError("GitHub did not return a valid account identity.")
        email = ""
        emails = await client.get("https://api.github.com/user/emails", headers=github_headers(token))
        if emails.status_code == 200:
            rows = emails.json()
            if isinstance(rows, list):
                primary = next((item for item in rows if isinstance(item, dict) and item.get("primary") and item.get("verified")), None)
                email = str(primary.get("email") or "").strip().casefold() if primary else ""
        return {"id": user_id, "login": login, "name": str(user.get("name") or "").strip(), "email": email}


async def verify_github_repository(token: str, owner: str, repository: str, branch: str) -> dict:
    """Confirm the account and exact configured repo/branch; return non-secret metadata."""
    base = f"https://api.github.com/repos/{owner}/{repository}"
    async with httpx.AsyncClient(timeout=httpx.Timeout(12, connect=5), follow_redirects=False) as client:
        user_response = await client.get("https://api.github.com/user", headers=github_headers(token))
        if user_response.status_code in {401, 403}:
            raise PermissionError("GitHub rejected this account's authorization.")
        user_response.raise_for_status()
        user = user_response.json()
        repo_response = await client.get(base, headers=github_headers(token))
        if repo_response.status_code in {401, 403, 404}:
            raise PermissionError("This GitHub account cannot access the configured Contnental repository.")
        repo_response.raise_for_status()
        repo = repo_response.json()
        expected = f"{owner}/{repository}".casefold()
        if str(repo.get("full_name", "")).casefold() != expected:
            raise PermissionError("GitHub returned a repository outside the configured Contnental identity.")
        branch_response = await client.get(base + "/branches/" + quote(branch, safe=""), headers=github_headers(token))
        if branch_response.status_code in {401, 403, 404}:
            raise PermissionError("The configured branch is not accessible to this GitHub account.")
        branch_response.raise_for_status()
        branch_data = branch_response.json()
        commit_sha = str((branch_data.get("commit") or {}).get("sha") or "")
        if len(commit_sha) != 40 or any(character not in "0123456789abcdefABCDEF" for character in commit_sha):
            raise ValueError("GitHub did not return a valid commit SHA for the configured branch.")
        return {"login": str(user.get("login") or ""), "repository_identity": expected, "branch": branch, "commit_sha": commit_sha}
