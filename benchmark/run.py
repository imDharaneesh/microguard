"""Benchmark MicroGuard against "Semgrep alone" on the generated cases.

    python benchmark/generate.py
    python benchmark/run.py                       # offline: MicroGuard rules for the baseline
    python benchmark/run.py --registry            # also run Semgrep's public p/python + p/flask rules (needs internet)
    python benchmark/run.py --cases path/to/repos # run on your own (unseen) repositories, no labels needed

Writes benchmark/results.json and benchmark/RESULTS.md.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))

os.environ.setdefault("MG_OFFLINE_FEEDS", "1")
os.environ.setdefault("MG_DATA_DIR", str(HERE / ".bench-data"))

from microguard.models import Status  # noqa: E402
from microguard.pipeline.orchestrator import scan_path  # noqa: E402
from microguard.scanners.runners import RULES  # noqa: E402

PROVEN = {Status.CONFIRMED, Status.VERIFIED, Status.FIXED}


def semgrep_alone(case: Path, registry: bool) -> dict:
    configs = ["--config", str(RULES)] + (["--config", "p/python", "--config", "p/flask"] if registry else [])
    t = time.time()
    proc = subprocess.run(["semgrep", *configs, "--json", "--metrics=off", "--quiet", "--disable-version-check", "app.py"],
                          cwd=case, capture_output=True, text=True)
    data = json.loads(proc.stdout or "{}")
    classes, blocking = set(), False
    for r in data.get("results", []):
        meta = r.get("extra", {}).get("metadata", {})
        rule = r["check_id"].lower()
        cls = meta.get("class") or ("sqli" if "sql" in rule else "secret" if "secret" in rule or "key" in rule else "other")
        classes.add(cls)
        blocking |= r.get("extra", {}).get("severity") == "ERROR"
    return {"classes": sorted(classes), "block": blocking, "findings": len(data.get("results", [])), "seconds": round(time.time() - t, 2)}


def run(cases_dir: Path, registry: bool) -> dict:
    rows = []
    for case in sorted(p for p in cases_dir.iterdir() if p.is_dir()):
        labels_file = case / "labels.json"
        expected = json.loads(labels_file.read_text())["expected"] if labels_file.exists() else None
        t = time.time()
        ctx = scan_path(case, repo=f"bench/{case.name}", persist=False)
        seconds = round(time.time() - t, 2)
        proven = sorted({f.vuln_class for f in ctx.findings if f.status in PROVEN})
        fixes = [f for f in ctx.findings if f.status in PROVEN and f.vuln_class in ("idor", "missing_auth", "sqli", "secret")]
        rows.append({
            "case": case.name, "expected": expected, "decision": ctx.decision.value if ctx.decision else None,
            "proven": proven, "all_findings": [(f.vuln_class, f.status.value) for f in ctx.findings],
            "fixes_total": len(fixes), "fixes_verified": sum(1 for f in fixes if f.status == Status.VERIFIED),
            "combined_verified": ctx.combined_verified, "seconds": seconds, "baseline": semgrep_alone(case, registry),
        })
        print(f"{case.name:45} {rows[-1]['decision']:7} proven={proven} baseline={rows[-1]['baseline']['classes']} {seconds}s")
    return summarise(rows)


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.0f}% ({a}/{b})" if b else "n/a"


def summarise(rows: list[dict]) -> dict:
    labelled = [r for r in rows if r["expected"] is not None]
    bugs = [r for r in labelled if r["expected"]]
    safe = [r for r in labelled if not r["expected"]]
    s = {"cases": len(rows), "bug_cases": len(bugs), "safe_cases": len(safe)}
    if labelled:
        s["mg_recall"] = sum(all(c in r["proven"] for c in r["expected"]) for r in bugs)
        s["mg_blocked_bugs"] = sum(r["decision"] == "BLOCK" for r in bugs)
        s["mg_false_block"] = sum(r["decision"] == "BLOCK" for r in safe)
        s["mg_safe_review"] = sum(r["decision"] == "REVIEW" for r in safe)
        blocked = [r for r in labelled if r["decision"] == "BLOCK"]
        s["mg_block_precision"] = sum(bool(r["expected"]) for r in blocked), len(blocked)
        s["bl_recall"] = sum(all(c in r["baseline"]["classes"] for c in r["expected"]) for r in bugs)
        s["bl_blocked_bugs"] = sum(r["baseline"]["block"] for r in bugs)
        s["bl_false_block"] = sum(r["baseline"]["block"] for r in safe)
        bl_blocked = [r for r in labelled if r["baseline"]["block"]]
        s["bl_block_precision"] = sum(bool(r["expected"]) for r in bl_blocked), len(bl_blocked)
        per_class = {}
        for cls in ("idor", "missing_auth", "sqli", "secret"):
            rs = [r for r in bugs if cls in r["expected"]]
            per_class[cls] = {"cases": len(rs), "microguard": sum(cls in r["proven"] for r in rs),
                              "semgrep_alone": sum(cls in r["baseline"]["classes"] for r in rs)}
        s["per_class"] = per_class
    s["fixes_verified"] = sum(r["fixes_verified"] for r in rows), sum(r["fixes_total"] for r in rows)
    s["median_seconds"] = statistics.median(r["seconds"] for r in rows) if rows else 0
    s["max_seconds"] = max((r["seconds"] for r in rows), default=0)
    return {"summary": s, "rows": rows}


def write_markdown(res: dict, path: Path, registry: bool) -> None:
    s = res["summary"]
    lines = ["# Benchmark results", "", f"Generated by `benchmark/run.py`. Cases: {s['cases']} "
             f"({s.get('bug_cases', 0)} with one seeded bug, {s.get('safe_cases', 0)} safe look-alikes).",
             f"Baseline: Semgrep alone with {'MicroGuard rules + public p/python + p/flask' if registry else 'the same MicroGuard Semgrep rules, no proof, no heuristics'}.",
             "MicroGuard ran in offline mode (no LLM) and local sandbox mode.", ""]
    if "mg_recall" in s:
        lines += ["| Metric | MicroGuard | Semgrep alone |", "|---|---|---|",
                  f"| Seeded bugs detected | {pct(s['mg_recall'], s['bug_cases'])} (proven by exploit or pattern) | {pct(s['bl_recall'], s['bug_cases'])} (reported) |",
                  f"| Bug cases that would be blocked | {pct(s['mg_blocked_bugs'], s['bug_cases'])} | {pct(s['bl_blocked_bugs'], s['bug_cases'])} |",
                  f"| Precision of BLOCK | {pct(*s['mg_block_precision'])} | {pct(*s['bl_block_precision'])} |",
                  f"| Safe apps wrongly blocked | {s['mg_false_block']} of {s['safe_cases']} | {s['bl_false_block']} of {s['safe_cases']} |",
                  f"| Safe apps sent to human review | {s['mg_safe_review']} of {s['safe_cases']} | n/a |",
                  f"| Auto-fixes verified (exploit blocked + no regressions) | {pct(*s['fixes_verified'])} | no fixes |",
                  f"| Median / max time per repository | {s['median_seconds']}s / {s['max_seconds']}s | |", "",
                  "## By bug class", "", "| Class | Cases | MicroGuard proven | Semgrep alone reported |", "|---|---|---|---|"]
        for cls, v in s["per_class"].items():
            lines.append(f"| {cls} | {v['cases']} | {v['microguard']} | {v['semgrep_alone']} |")
    lines += ["", "## Every case", "", "| Case | Expected | MicroGuard decision | Proven | Fixes verified | Semgrep alone |", "|---|---|---|---|---|---|"]
    for r in res["rows"]:
        lines.append(f"| {r['case']} | {', '.join(r['expected'] or []) or 'safe' if r['expected'] is not None else '?'} | {r['decision']} | "
                     f"{', '.join(r['proven']) or '-'} | {r['fixes_verified']}/{r['fixes_total']} | {', '.join(r['baseline']['classes']) or '-'} |")
    path.write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", default=str(HERE / "cases"))
    ap.add_argument("--registry", action="store_true")
    ap.add_argument("--out", default=str(HERE))
    a = ap.parse_args()
    result = run(Path(a.cases), a.registry)
    out = Path(a.out)
    (out / "results.json").write_text(json.dumps(result, indent=2))
    write_markdown(result, out / "RESULTS.md", a.registry)
    print(json.dumps(result["summary"], indent=2))
