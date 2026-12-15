"""Command line: scan a folder, verify receipts, run the API, worker or MCP server."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="microguard", description="MicroGuard AI: action security for code")
    sub = p.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="scan a local repository folder")
    sc.add_argument("path")
    sc.add_argument("--changed", nargs="*", help="only these changed files (default: whole repo)")
    sc.add_argument("--json", dest="json_out", help="write the full result as JSON to this file")
    sc.add_argument("--patch", help="write the verified fix as a unified diff to this file")
    sc.add_argument("--no-persist", action="store_true", help="do not store the scan or receipt")
    sc.add_argument("--fail-on", choices=["block", "review", "never"], default="block",
                    help="exit code 1 when the decision is at least this strict (for CI merge gates)")

    vr = sub.add_parser("verify-receipt", help="verify one signed receipt")
    vr.add_argument("receipt_id")
    sub.add_parser("verify-chain", help="verify every receipt and the hash chain")
    sub.add_parser("public-key", help="print the receipt signing public key")
    srv = sub.add_parser("serve", help="run the API and dashboard")
    srv.add_argument("--host", default="0.0.0.0")
    srv.add_argument("--port", type=int, default=8000)
    sub.add_parser("worker", help="run the Redis queue worker")
    sub.add_parser("mcp", help="run the MCP server (stdio) for AI coding agents")

    a = p.parse_args(argv)

    if a.cmd == "scan":
        from .pipeline.orchestrator import scan_path
        from .report import text_table
        ctx = scan_path(a.path, repo=f"local/{Path(a.path).resolve().name}", changed_files=a.changed, persist=not a.no_persist)
        print(text_table(ctx))
        for line in ctx.stage_log:
            print(f"  [{line['stage']}] {line['message'].splitlines()[0][:140]}")
        if a.json_out:
            with open(a.json_out, "w") as fh:
                fh.write(ctx.model_dump_json(indent=2))
        if a.patch and ctx.combined_patch:
            with open(a.patch, "w") as fh:
                fh.write(ctx.combined_patch)
            print(f"verified fix written to {a.patch}")
        order = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}
        limit = {"block": 2, "review": 1, "never": 99}[a.fail_on]
        return 1 if ctx.decision and order[ctx.decision.value] >= limit else 0

    if a.cmd == "verify-receipt":
        from .receipts import signer
        from .storage import db
        r = db.get_receipt(a.receipt_id)
        if not r:
            print("receipt not found")
            return 2
        ok, msg = signer.verify(r["envelope"])
        print(json.dumps({"receipt_id": a.receipt_id, "valid": ok, "message": msg}, indent=2))
        return 0 if ok else 1

    if a.cmd == "verify-chain":
        from .storage import db
        ok, n, msg = db.verify_chain()
        print(f"{'VALID' if ok else 'INVALID'}: {n} receipts. {msg}")
        return 0 if ok else 1

    if a.cmd == "public-key":
        from .receipts import signer
        print(signer.public_key_pem())
        return 0

    if a.cmd == "serve":
        import uvicorn
        uvicorn.run("microguard.api.main:app", host=a.host, port=a.port)
        return 0

    if a.cmd == "worker":
        from redis import Redis
        from rq import Queue, Worker
        from .config import get_settings
        conn = Redis.from_url(get_settings().redis_url or "redis://localhost:6379/0")
        Worker([Queue("microguard", connection=conn)], connection=conn).work()
        return 0

    if a.cmd == "mcp":
        from .mcp_server import main as mcp_main
        mcp_main()
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
