"""Background job: handle one pull-request event end to end."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from ..config import get_settings
from ..models import Decision, ScanContext
from ..pipeline.orchestrator import load_profile, run_pipeline
from ..report import markdown, title
from ..storage import db
from .client import GitHubClient


def process_pr_event(payload: dict) -> dict:
    s = get_settings()
    pr = payload["pull_request"]
    repo = payload["repository"]["full_name"]
    number = pr["number"]
    sha = pr["head"]["sha"]
    gh = GitHubClient(installation_id=(payload.get("installation") or {}).get("id"))
    details = f"{s.public_url.rstrip('/')}/#/scans"
    try:
        gh.check_run(repo, sha, None, "MicroGuard is checking this pull request", "Detect, prove, fix, verify, decide, record.",
                     details, status="in_progress")
    except Exception:  # noqa: BLE001 - reporting progress is best effort
        pass

    workdir = Path(tempfile.mkdtemp(prefix="mg-pr-"))
    try:
        gh.clone(repo, sha, workdir / "repo")
        changed = gh.pr_files(repo, number)
        repo_path = workdir / "repo"
        ctx = ScanContext(repo=repo, pr=number, head_sha=sha, repo_path=str(repo_path), changed_files=changed,
                          profile=load_profile(repo_path))
        ctx = run_pipeline(ctx)
        fix_url = None
        if ctx.decision == Decision.BLOCK and ctx.combined_verified and ctx.patched_files:
            files = {**ctx.patched_files, **ctx.regression_tests}
            fix_url = gh.open_fix_pr(
                repo, base_branch=pr["head"]["ref"], base_sha=sha, branch=f"microguard/fix-{ctx.scan_id.lower()}",
                files=files, title=f"MicroGuard: fix {len(ctx.patched_files)} file(s) and add {len(ctx.regression_tests)} regression test(s) for PR #{number}",
                body=markdown(ctx) + "\n\n```diff\n" + (ctx.combined_patch or "")[:50000] + "\n```",
            )
            ctx.log("record", f"fix PR opened: {fix_url}")
            db.save_scan(ctx, "done")
        details = f"{s.public_url.rstrip('/')}/#/scans/{ctx.scan_id}"
        gh.check_run(repo, sha, ctx.decision.value if ctx.decision else "REVIEW", title(ctx),
                     markdown(ctx, details, fix_url), details)
        return {"scan_id": ctx.scan_id, "decision": ctx.decision.value if ctx.decision else None, "fix_pr": fix_url}
    except Exception as e:  # noqa: BLE001 - fail safe: a crash must never look like ALLOW
        try:
            gh.check_run(repo, sha, "REVIEW", "MicroGuard could not finish; human review required", str(e)[:2000], details)
        finally:
            raise
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
