"""MCP server so AI coding agents can ask MicroGuard *before* they push.

Tool: check_change(path, changed_files) runs the full pipeline on a local checkout
and returns the decision, the proof for each finding and the verified fix diff.
The agent sees exactly what the merge gate will say, and can apply the fix first.
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from .pipeline.orchestrator import scan_path

mcp = FastMCP("microguard")


@mcp.tool()
def check_change(path: str, changed_files: list[str] | None = None) -> dict:
    """Check a local repository (or only the changed files) before opening a pull request.

    Returns decision (ALLOW / REVIEW / BLOCK), findings with proof and risk, cited
    controls, a verified fix as a unified diff when available, and the receipt ID.
    """
    ctx = scan_path(path, repo=f"agent/{path}", changed_files=changed_files)
    return {
        "decision": ctx.decision.value if ctx.decision else None,
        "receipt_id": ctx.receipt_id,
        "findings": [{
            "id": f.id, "class": f.vuln_class, "cwe": f.cwe, "where": f.route or f"{f.file}:{f.line}",
            "status": f.status.value, "risk": f.risk, "decision": f.decision.value if f.decision else None,
            "proof": (f.proof.before or f.proof.detail) if f.proof else None,
            "controls": [c["ref"] for c in f.controls],
        } for f in ctx.findings],
        "verified_fix_diff": ctx.combined_patch if ctx.combined_verified else None,
    }


@mcp.tool()
def merge_policy() -> str:
    """Explain the merge policy the gate enforces."""
    return ("BLOCK if a finding is confirmed by an exploit test and risk >= 70; REVIEW if a finding is "
            "unconfirmed or risk is 40-69; otherwise ALLOW. The LLM never makes the final call.")


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
