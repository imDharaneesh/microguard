"""GitHub integration: webhook verification, GitHub App auth, check runs and fix PRs.

Least privilege: the GitHub App needs Checks (write), Contents (write, only to push
fix branches), Pull requests (write) and Metadata (read). MicroGuard never merges
and never pushes to an existing branch: it only opens a separate fix PR.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import subprocess
import time
from pathlib import Path

import httpx
import jwt

from ..config import get_settings

API = "https://api.github.com"
CONCLUSION = {"ALLOW": "success", "REVIEW": "action_required", "BLOCK": "failure"}


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not secret or not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)


class GitHubClient:
    def __init__(self, installation_id: int | None = None):
        self.s = get_settings()
        self.installation_id = installation_id
        self._token: str | None = None

    # ------------------------------------------------------------ auth
    def token(self) -> str:
        if self._token:
            return self._token
        has_key = self.s.github_private_key or self.s.github_private_key_path
        if self.s.github_app_id and has_key and self.installation_id:
            now = int(time.time())
            key = self.s.github_private_key or Path(self.s.github_private_key_path).read_text()
            app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": self.s.github_app_id}, key, algorithm="RS256")
            r = httpx.post(f"{API}/app/installations/{self.installation_id}/access_tokens",
                           headers={"Authorization": f"Bearer {app_jwt}", "Accept": "application/vnd.github+json"}, timeout=20)
            r.raise_for_status()
            self._token = r.json()["token"]
        elif self.s.github_token:
            self._token = self.s.github_token
        else:
            raise RuntimeError("No GitHub credentials: set GITHUB_APP_ID + GITHUB_PRIVATE_KEY (or _PATH), or GITHUB_TOKEN")
        return self._token

    def _req(self, method: str, path: str, **kw) -> httpx.Response:
        headers = {"Authorization": f"Bearer {self.token()}", "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28"}
        r = httpx.request(method, f"{API}{path}", headers=headers, timeout=30, **kw)
        r.raise_for_status()
        return r

    # ------------------------------------------------------------ reading
    def pr(self, repo: str, number: int) -> dict:
        return self._req("GET", f"/repos/{repo}/pulls/{number}").json()

    def pr_files(self, repo: str, number: int) -> list[str]:
        files, page = [], 1
        while True:
            batch = self._req("GET", f"/repos/{repo}/pulls/{number}/files", params={"per_page": 100, "page": page}).json()
            files += [f["filename"] for f in batch if f.get("status") != "removed"]
            if len(batch) < 100:
                return files
            page += 1

    def clone(self, repo: str, sha: str, dest: Path) -> Path:
        url = f"https://x-access-token:{self.token()}@github.com/{repo}.git"
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "fetch", "-q", "--depth", "1", url, sha], check=True, timeout=180)
        subprocess.run(["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"], check=True)
        return dest

    # ------------------------------------------------------------ writing
    def check_run(self, repo: str, sha: str, decision: str | None, title: str, summary: str, details_url: str,
                  status: str = "completed") -> dict:
        body = {"name": "MicroGuard", "head_sha": sha, "status": status, "details_url": details_url,
                "output": {"title": title, "summary": summary[:65000]}}
        if status == "completed":
            body["conclusion"] = CONCLUSION.get(decision or "REVIEW", "action_required")
        return self._req("POST", f"/repos/{repo}/check-runs", json=body).json()

    def open_fix_pr(self, repo: str, base_branch: str, base_sha: str, branch: str, files: dict[str, str],
                    title: str, body: str) -> str:
        self._req("POST", f"/repos/{repo}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": base_sha})
        for path, content in files.items():
            payload = {"message": f"MicroGuard: {title} ({path})", "content": base64.b64encode(content.encode()).decode(),
                       "branch": branch}
            try:
                existing = self._req("GET", f"/repos/{repo}/contents/{path}", params={"ref": branch}).json()
                payload["sha"] = existing["sha"]
            except httpx.HTTPStatusError:
                pass
            self._req("PUT", f"/repos/{repo}/contents/{path}", json=payload)
        pr = self._req("POST", f"/repos/{repo}/pulls", json={"title": title, "head": branch, "base": base_branch, "body": body}).json()
        return pr["html_url"]
