"""Human-readable summaries for the PR check, the CLI and the fix PR."""

from __future__ import annotations

from .models import ScanContext, Status

ICON = {"BLOCK": "[BLOCK]", "REVIEW": "[REVIEW]", "ALLOW": "[ALLOW]"}


def title(ctx: ScanContext) -> str:
    n = len([f for f in ctx.findings if f.status == Status.VERIFIED or f.status == Status.CONFIRMED])
    d = ctx.decision.value if ctx.decision else "REVIEW"
    if d == "BLOCK":
        return f"BLOCK: {n} proven security issue(s); fix PR available" if ctx.combined_patch else f"BLOCK: {n} proven security issue(s)"
    if d == "REVIEW":
        return "REVIEW: a person must check the findings below"
    return "ALLOW: no proven security risk"


def markdown(ctx: ScanContext, dashboard_url: str | None = None, fix_pr_url: str | None = None) -> str:
    d = ctx.decision.value if ctx.decision else "REVIEW"
    lines = [f"## MicroGuard decision: **{d}**", ""]
    if fix_pr_url:
        lines += [f"A tested fix is ready: {fix_pr_url}", ""]
    if not ctx.findings:
        lines.append("No security findings in the changed code.")
    else:
        lines += ["| Decision | Issue | Where | Risk | Proof | Fix |", "|---|---|---|---|---|---|"]
        for f in ctx.findings:
            where = f.route or f"{f.file}:{f.line}"
            proof = (f.proof.before or f.proof.detail or "") if f.proof else ""
            fix = f.fix_template or ("-" if f.status != Status.CONFIRMED else "manual fix needed")
            lines.append(f"| {f.decision.value if f.decision else '-'} | {f.title} ({f.cwe}) | `{where}` | {f.risk} | {proof[:120]} | {fix} |")
        lines += ["", "**Cited controls**"]
        seen = set()
        for f in ctx.findings:
            for c in f.controls:
                if c["id"] not in seen:
                    seen.add(c["id"])
                    lines.append(f"- {c['framework']}: {c['ref']}")
    lines += ["", f"Signed receipt: `{ctx.receipt_id}`" + (f" ([verify]({dashboard_url}))" if dashboard_url else ""),
              "", "_The LLM suggests, the sandbox proves, the policy decides, the signature records._"]
    return "\n".join(lines)


def text_table(ctx: ScanContext) -> str:
    rows = [f"Decision: {ctx.decision.value if ctx.decision else 'n/a'}   receipt: {ctx.receipt_id}", ""]
    rows.append(f"{'ID':13} {'CLASS':13} {'STATUS':12} {'RISK':>4}  {'DECISION':8} WHERE")
    for f in ctx.findings:
        rows.append(f"{f.id:13} {f.vuln_class:13} {f.status.value:12} {f.risk:>4}  {(f.decision.value if f.decision else '-'):8} {f.route or f'{f.file}:{f.line}'}")
    return "\n".join(rows)
