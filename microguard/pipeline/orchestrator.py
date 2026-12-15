"""Run the stage chain for one scan and persist the result."""

from __future__ import annotations

import time
import traceback
from pathlib import Path

import yaml

from ..models import Decision, RepoProfile, ScanContext
from .stages import DEFAULT_STAGES, RecordStage, Stage


def load_profile(repo: Path) -> RepoProfile:
    for name in (".microguard.yml", ".microguard.yaml"):
        p = repo / name
        if p.exists():
            data = yaml.safe_load(p.read_text()) or {}
            return RepoProfile.model_validate(data)
    return RepoProfile()


def run_pipeline(ctx: ScanContext, persist: bool = True, approver: str | None = None,
                 stages: list[Stage] | None = None) -> ScanContext:
    from ..storage import db

    chain = stages or [cls() for cls in DEFAULT_STAGES] + [RecordStage(persist=persist, approver=approver)]
    if persist:
        db.save_scan(ctx, "running")
    for stage in chain:
        start = time.time()
        try:
            ctx = stage.run(ctx)
        except Exception as e:  # noqa: BLE001 - fail safe: never ALLOW after an error
            ctx.log(stage.name, f"stage failed: {e.__class__.__name__}: {e}")
            ctx.log(stage.name, traceback.format_exc(limit=3))
            ctx.decision = Decision.REVIEW
            if not isinstance(stage, RecordStage):
                try:
                    ctx = RecordStage(persist=persist, approver=approver).run(ctx)
                except Exception as e2:  # noqa: BLE001
                    ctx.log("record", f"could not sign receipt: {e2}")
            break
        finally:
            ctx.timings[stage.name] = round(time.time() - start, 2)
    if persist:
        db.save_scan(ctx, "done")
    return ctx


def scan_path(path: str | Path, repo: str = "local", pr: int | None = None, head_sha: str | None = None,
              changed_files: list[str] | None = None, persist: bool = True) -> ScanContext:
    repo_path = Path(path).resolve()
    ctx = ScanContext(repo=repo, pr=pr, head_sha=head_sha, repo_path=str(repo_path),
                      changed_files=changed_files, profile=load_profile(repo_path))
    return run_pipeline(ctx, persist=persist)
