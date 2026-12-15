"""REST API, GitHub webhook endpoint and dashboard hosting."""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .. import __version__
from ..config import get_settings
from ..github.client import verify_signature
from ..pipeline.orchestrator import scan_path
from ..receipts import signer
from ..storage import db

app = FastAPI(title="MicroGuard AI", version=__version__,
              description="Action security for code: control every AI-written merge, prove every decision.")
STATIC = Path(__file__).parent / "static"
PR_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}


def require_key(x_api_key: str | None = Header(default=None)) -> None:
    keys = get_settings().api_keys
    if keys and x_api_key not in keys:
        raise HTTPException(status_code=401, detail="missing or invalid X-API-Key")


def _enqueue(func_path: str, payload: dict, background: BackgroundTasks) -> str:
    s = get_settings()
    if s.redis_url:
        from redis import Redis
        from rq import Queue
        job = Queue("microguard", connection=Redis.from_url(s.redis_url)).enqueue(func_path, payload, job_timeout=900)
        return job.id
    module, func = func_path.rsplit(".", 1)
    fn = getattr(__import__(module, fromlist=[func]), func)
    background.add_task(threading.Thread(target=fn, args=(payload,), daemon=True).start)
    return "in-process"


@app.get("/health")
def health() -> dict:
    s = get_settings()
    return {"status": "ok", "version": __version__, "llm_mode": s.llm_mode, "sandbox": s.sandbox_mode,
            "policy": "opa" if s.opa_url else "local", "queue": "redis" if s.redis_url else "in-process"}


@app.post("/webhooks/github", status_code=202)
async def github_webhook(request: Request, background: BackgroundTasks,
                         x_hub_signature_256: str | None = Header(default=None),
                         x_github_event: str | None = Header(default=None)) -> dict:
    body = await request.body()
    if not verify_signature(get_settings().github_webhook_secret, body, x_hub_signature_256):
        raise HTTPException(status_code=401, detail="invalid webhook signature")
    payload = json.loads(body)
    if x_github_event == "ping":
        return {"ok": True, "pong": True}
    if x_github_event != "pull_request" or payload.get("action") not in PR_ACTIONS:
        return {"ok": True, "ignored": f"{x_github_event}:{payload.get('action')}"}
    job = _enqueue("microguard.github.jobs.process_pr_event", payload, background)
    return {"ok": True, "queued": job}


class LocalScan(BaseModel):
    path: str
    changed_files: list[str] | None = None


@app.post("/v1/scans", dependencies=[Depends(require_key)])
def create_scan(req: LocalScan) -> dict:
    root = Path(os.environ.get("MG_LOCAL_SCAN_ROOT", ".")).resolve()
    target = (root / req.path).resolve()
    if root not in target.parents and target != root:
        raise HTTPException(status_code=400, detail="path must be inside MG_LOCAL_SCAN_ROOT")
    if not target.is_dir():
        raise HTTPException(status_code=404, detail="directory not found")
    ctx = scan_path(target, repo=f"local/{target.name}", changed_files=req.changed_files)
    return db.get_scan(ctx.scan_id)


@app.get("/v1/scans", dependencies=[Depends(require_key)])
def scans(limit: int = 50) -> list[dict]:
    return db.list_scans(limit)


@app.get("/v1/scans/{scan_id}", dependencies=[Depends(require_key)])
def scan(scan_id: str) -> dict:
    s = db.get_scan(scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="scan not found")
    return s


@app.get("/v1/findings", dependencies=[Depends(require_key)])
def findings(scan_id: str) -> list[dict]:
    s = scan(scan_id)
    return s["context"].get("findings", [])


@app.get("/v1/decisions/{scan_id}", dependencies=[Depends(require_key)])
def decision(scan_id: str) -> dict:
    s = scan(scan_id)
    return {"scan_id": scan_id, "decision": s["decision"], "receipt_id": s["receipt_id"], "counts": s["counts"]}


@app.get("/v1/receipts/verify-chain", dependencies=[Depends(require_key)])
def verify_chain() -> dict:
    ok, n, msg = db.verify_chain()
    return {"valid": ok, "receipts": n, "message": msg}


@app.get("/v1/receipts/{receipt_id}", dependencies=[Depends(require_key)])
def receipt(receipt_id: str) -> dict:
    r = db.get_receipt(receipt_id)
    if not r:
        raise HTTPException(status_code=404, detail="receipt not found")
    r["statement"] = signer.decode(r["envelope"])
    return r


@app.get("/v1/receipts/{receipt_id}/verify", dependencies=[Depends(require_key)])
def verify_receipt(receipt_id: str) -> dict:
    r = db.get_receipt(receipt_id)
    if not r:
        raise HTTPException(status_code=404, detail="receipt not found")
    ok, msg = signer.verify(r["envelope"])
    hash_ok = signer.envelope_hash(r["envelope"]) == r["sha256"]
    return {"receipt_id": receipt_id, "valid": ok and hash_ok, "signature": msg,
            "hash": "matches the append-only log" if hash_ok else "does not match the log"}


@app.post("/v1/receipts/verify")
def verify_uploaded(envelope: dict) -> dict:
    ok, msg = signer.verify(envelope)
    return {"valid": ok, "signature": msg}


@app.get("/v1/public-key")
def public_key() -> JSONResponse:
    return JSONResponse({"algorithm": "ed25519", "pem": signer.public_key_pem()})


if STATIC.exists():
    app.mount("/assets", StaticFiles(directory=STATIC / "assets"), name="assets")

    @app.get("/")
    def dashboard() -> FileResponse:
        return FileResponse(STATIC / "index.html")
