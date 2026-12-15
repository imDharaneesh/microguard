import hashlib
import hmac
import json
import shutil

from fastapi.testclient import TestClient

from microguard.github import jobs
from microguard.github.client import CONCLUSION, verify_signature


def sign(secret, body):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_signature_check():
    body = b'{"a":1}'
    assert verify_signature("s3cret", body, sign("s3cret", body))
    assert not verify_signature("s3cret", body, sign("other", body))
    assert not verify_signature("", body, sign("", body))


def test_webhook_rejects_bad_signature(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "s3cret")
    from microguard import config
    config.reset_settings()
    from microguard.api.main import app
    c = TestClient(app)
    r = c.post("/webhooks/github", content=b"{}", headers={"X-Hub-Signature-256": "sha256=00", "X-GitHub-Event": "ping"})
    assert r.status_code == 401
    body = b'{"zen":"hi"}'
    r = c.post("/webhooks/github", content=body, headers={"X-Hub-Signature-256": sign("s3cret", body), "X-GitHub-Event": "ping"})
    assert r.status_code == 202 and r.json()["pong"]


def test_api_requires_key_when_configured(monkeypatch):
    monkeypatch.setenv("MG_API_KEYS", "k1")
    from microguard import config
    config.reset_settings()
    from microguard.api.main import app
    c = TestClient(app)
    assert c.get("/v1/scans").status_code == 401
    assert c.get("/v1/scans", headers={"X-API-Key": "k1"}).status_code == 200


def test_pr_event_end_to_end_with_fake_github(monkeypatch, demo_copy):
    calls = {"checks": [], "fix": None}

    class FakeGitHub:
        def __init__(self, installation_id=None):
            pass

        def clone(self, repo, sha, dest):
            shutil.copytree(demo_copy, dest)
            return dest

        def pr_files(self, repo, number):
            return ["app.py"]

        def check_run(self, repo, sha, decision, title, summary, details_url, status="completed"):
            calls["checks"].append((status, decision, title, summary))
            return {}

        def open_fix_pr(self, repo, base_branch, base_sha, branch, files, title, body):
            calls["fix"] = (base_branch, branch, sorted(files))
            return "https://github.com/org/app/pull/2"

    monkeypatch.setattr(jobs, "GitHubClient", FakeGitHub)
    payload = {"action": "opened", "repository": {"full_name": "org/app"}, "installation": {"id": 1},
               "pull_request": {"number": 1, "head": {"sha": "abc123", "ref": "feature/invoices"}}}
    out = jobs.process_pr_event(json.loads(json.dumps(payload)))
    assert out["decision"] == "BLOCK"
    final = calls["checks"][-1]
    assert final[0] == "completed" and final[1] == "BLOCK" and CONCLUSION["BLOCK"] == "failure"
    assert "MicroGuard decision: **BLOCK**" in final[3] and "OWASP Top 10:2025" in final[3]
    base, branch, files = calls["fix"]
    assert base == "feature/invoices" and branch.startswith("microguard/fix-")
    assert "app.py" in files and any(f.startswith("tests/test_microguard_") for f in files)
