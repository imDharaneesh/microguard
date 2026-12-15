"""The seven stages: Detect, Prove, Prioritise, Fix + Verify, Decide, Record.

Pattern: Chain of Responsibility. Each stage takes the ScanContext, adds to it and
hands it on. Any stage may stop the chain; the orchestrator then fails safe (REVIEW).
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from ..ai.context_builder import RouteSlice, build_slices
from ..ai.detector import heuristic_findings, llm_findings, merge
from ..ai.llm import LLMUnavailable
from ..compliance.rag import cite
from ..config import get_settings
from ..exploits import templates as exploit_tpl
from ..fixes.templates import TEMPLATES, unified_diff
from ..models import Decision, Finding, Proof, ScanContext, Status
from ..policy.engine import POLICY_VERSION, decide, strictest
from ..receipts import signer
from ..risk.engine import kev_ids, score
from ..sandbox.runner import copy_repo, run_tests
from ..scanners.runners import _entropy, looks_like_secret, run_gitleaks, run_pip_audit, run_semgrep


class Stage:
    name = "stage"

    def run(self, ctx: ScanContext) -> ScanContext:  # pragma: no cover - interface
        raise NotImplementedError


def _slice_for(slices: list[RouteSlice], file: str, line: int) -> RouteSlice | None:
    for s in slices:
        if s.file == file and s.line - 3 <= line <= s.end_line:
            return s
    return None


class DetectStage(Stage):
    name = "detect"

    def run(self, ctx: ScanContext) -> ScanContext:
        repo = ctx.path
        files = ctx.changed_files
        slices = build_slices(repo, files, ctx.profile.owner_field)
        ctx.log(self.name, f"{len(slices)} route slices built")
        found: list[Finding] = []

        semgrep_hits, msg = run_semgrep(repo, files)
        ctx.log(self.name, msg)
        secrets, msg = run_gitleaks(repo, files)
        ctx.log(self.name, msg)
        if get_settings().offline_feeds or (files and "requirements.txt" not in files):
            ctx.log(self.name, "pip-audit skipped (requirements.txt unchanged or offline)")
            deps = []
        else:
            deps, msg = run_pip_audit(repo)
            ctx.log(self.name, msg)

        for sl in slices:
            found += heuristic_findings(sl, ctx.profile)
        if get_settings().llm_mode == "litellm":
            interesting = [s for s in slices if s.sql or s.outbound_from_input or any(_slice_for([s], h.file, h.line) for h in semgrep_hits)]
            for sl in interesting:
                try:
                    found += llm_findings(sl, ctx.profile)
                except LLMUnavailable as e:
                    ctx.log(self.name, f"LLM unavailable for {sl.route}, heuristics only: {e}")
                    break
        else:
            ctx.log(self.name, "LLM mode offline: deterministic heuristics only")

        for hit in semgrep_hits:
            sl = _slice_for(slices, hit.file, hit.line)
            if hit.vuln_class == "secret":
                secrets.append(hit)
            elif hit.vuln_class == "idor":
                for f in found:
                    if f.vuln_class == "idor" and sl and f.route == sl.route:
                        f.sources.append(hit.sources[0])
            elif sl is not None:
                hit.route, hit.function, hit.status = sl.route, sl.function, Status.SUSPECTED
                hit.slots.update({"method": sl.methods[0], "path": sl.path})
                found.append(hit)
            else:
                found.append(hit)

        by_loc: dict[tuple, Finding] = {}
        for s in secrets:
            key = (s.file, s.line)
            if key in by_loc:
                by_loc[key].sources = sorted(set(by_loc[key].sources) | set(s.sources))
            else:
                by_loc[key] = s
        found += list(by_loc.values()) + deps

        ctx.findings = merge(found)
        for f in ctx.findings:
            sl = next((s for s in slices if s.route == f.route and s.file == f.file), None)
            if sl is not None:
                f.slots.setdefault("sql_text", " ".join(c.text for c in sl.sql))
                if f.vuln_class == "sqli":
                    f.slots.setdefault("query_param", exploit_tpl._query_param(sl.source))
        ctx.log(self.name, f"{len(ctx.findings)} findings after merge")
        return ctx


class ProveStage(Stage):
    name = "prove"

    def run(self, ctx: ScanContext) -> ScanContext:
        testable: list[tuple[Finding, str, str]] = []
        work = copy_repo(ctx.path)
        tdir, _ = exploit_tpl.tests_dir(work)
        kev = None
        for f in ctx.findings:
            if f.vuln_class == "secret":
                known = any(not s.endswith("generic-assigned-secret") and not s.startswith("semgrep") for s in f.sources)
                value = _literal_on_line(ctx.path / f.file, f.line)
                ent = _entropy(value) if value else 0.0
                if known or looks_like_secret(value):
                    f.status = Status.CONFIRMED
                    f.proof = Proof(kind="pattern", detail=f"matched by {', '.join(f.sources)}; value entropy {ent:.1f} bits/char")
                else:
                    f.status = Status.UNCONFIRMED
                    f.proof = Proof(kind="pattern", detail=f"credential-like name but low-entropy value ({ent:.1f}); human review")
            elif f.vuln_class == "dependency":
                kev = kev if kev is not None else kev_ids()
                known = sorted(set(f.slots.get("cves", [])) & kev)
                f.status = Status.CONFIRMED if known else Status.UNCONFIRMED
                f.proof = Proof(kind="advisory", detail=("listed in CISA KEV: " + ", ".join(known)) if known else "published advisory, no known exploitation")
            elif f.vuln_class in exploit_tpl.SUPPORTED:
                src = (ctx.path / f.file).read_text(encoding="utf-8", errors="replace")
                code = exploit_tpl.render(f, ctx.profile, work, _function_source(src, f.function))
                if code is None:
                    f.status = Status.UNCONFIRMED
                    f.proof = Proof(kind="none", detail="exploit template could not be filled for this route")
                    continue
                fname = exploit_tpl.test_filename(f)
                (tdir / fname).write_text(code)
                rel = str((tdir / fname).relative_to(work)).replace("\\", "/")
                testable.append((f, rel, code))
            else:
                f.status = Status.UNCONFIRMED
                f.proof = Proof(kind="none", detail="no exploit template for this class yet; sent to human review")

        if testable:
            report = run_tests(work, [t[1] for t in testable])
            ctx.log(self.name, f"sandbox ran {len(testable)} exploit tests in {report.duration:.1f}s")
            for f, rel, code in testable:
                name = exploit_tpl.test_name(f)
                st = report.status(name)
                msg = report.message(name)
                proof = Proof(kind="exploit_test", test_file=rel, test_code=code)
                if st == "failed" and exploit_tpl.MARKER in msg:
                    f.status = Status.CONFIRMED
                    proof.before = _first_marker_line(msg)
                elif st == "passed":
                    f.status = Status.UNCONFIRMED
                    proof.before = "exploit blocked: the safe behaviour already holds"
                else:
                    f.status = Status.UNCONFIRMED
                    proof.before = f"exploit test could not run ({st}): {msg.strip()[:200]}"
                f.proof = proof
        shutil.rmtree(work.parent, ignore_errors=True)
        ctx.log(self.name, f"{len(ctx.active(Status.CONFIRMED))} confirmed, {len(ctx.active(Status.UNCONFIRMED))} unconfirmed")
        return ctx


def _literal_on_line(path: Path, line: int) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore").splitlines()[line - 1]
    except (OSError, IndexError):
        return ""
    m = re.search(r"['\"]([^'\"]{8,})['\"]", text)
    return m.group(1) if m else ""


def _first_marker_line(msg: str) -> str:
    for line in msg.splitlines():
        if exploit_tpl.MARKER in line:
            return line.split(exploit_tpl.MARKER + ":", 1)[-1].strip().strip("'\"")
    return msg.strip()[:200]


def _function_source(src: str, name: str | None) -> str:
    if not name:
        return ""
    m = re.search(rf"def {re.escape(name)}\(.*?(?=\n    @|\n    def |\n    return app|\Z)", src, re.S)
    return m.group(0) if m else ""


class PrioritiseStage(Stage):
    name = "prioritise"

    def run(self, ctx: ScanContext) -> ScanContext:
        for f in ctx.findings:
            if f.status != Status.DISMISSED:
                score(f, ctx.profile, f.slots.get("sql_text", ""))
        ctx.findings.sort(key=lambda f: -f.risk)
        return ctx


class FixVerifyStage(Stage):
    name = "fix+verify"

    def run(self, ctx: ScanContext) -> ScanContext:
        targets = [f for f in ctx.active(Status.CONFIRMED) if f.vuln_class in TEMPLATES]
        if not targets:
            ctx.log(self.name, "nothing to fix")
            return ctx
        base_work = copy_repo(ctx.path)
        baseline = run_tests(base_work)
        shutil.rmtree(base_work.parent, ignore_errors=True)
        ctx.log(self.name, f"baseline: {len(baseline.passed)} tests pass" if baseline.ran else "baseline: no test suite found")
        for f in targets:
            self._fix_one(ctx, f, baseline.passed)
        self._combine(ctx, baseline.passed)
        return ctx

    def _fix_one(self, ctx: ScanContext, f: Finding, baseline: set[str]) -> None:
        original = (ctx.path / f.file).read_text(encoding="utf-8")
        for tpl_name, tpl in TEMPLATES[f.vuln_class][: get_settings().max_fix_attempts]:
            f.fix_attempts += 1
            new_src = tpl(original, f, ctx.profile)
            if new_src is None or new_src == original:
                f.note(f"template {tpl_name}: not applicable")
                continue
            work = copy_repo(ctx.path)
            try:
                (work / f.file).write_text(new_src, encoding="utf-8")
                ok, why = self._check(work, f, baseline)
            finally:
                shutil.rmtree(work.parent, ignore_errors=True)
            if ok:
                f.status = Status.VERIFIED
                f.fix_template = tpl_name
                f.fix_patch = unified_diff(f.file, original, new_src)
                if f.proof:
                    f.proof.after = "exploit blocked; all previously passing tests still pass" if f.proof.kind == "exploit_test" \
                        else "re-scan clean; all previously passing tests still pass"
                return
            f.note(f"template {tpl_name}: rejected ({why})")
        f.note("no fix template could be verified; a developer must fix this by hand")

    def _check(self, work: Path, f: Finding, baseline: set[str]) -> tuple[bool, str]:
        try:
            compile((work / f.file).read_text(encoding="utf-8"), f.file, "exec")
        except SyntaxError as e:
            return False, f"syntax error: {e}"
        selectors: list[str] | None = None
        if f.proof and f.proof.test_code:
            (work / f.proof.test_file).parent.mkdir(parents=True, exist_ok=True)
            (work / f.proof.test_file).write_text(f.proof.test_code)
        report = run_tests(work, selectors)
        if f.proof and f.proof.test_code:
            st = report.status(exploit_tpl.test_name(f))
            if st != "passed":
                return False, f"exploit test still {st}"
        regressions = [t for t in baseline if t not in report.passed]
        if regressions:
            return False, f"{len(regressions)} previously passing tests broke"
        if f.vuln_class in ("sqli", "secret"):
            hits, _ = run_semgrep(work, [f.file]) if f.vuln_class == "sqli" else run_gitleaks(work, [f.file])
            if any(h.vuln_class == f.vuln_class and abs(h.line - f.line) < 15 for h in hits):
                return False, "re-scan still reports the issue"
        return True, "ok"

    def _combine(self, ctx: ScanContext, baseline: set[str]) -> None:
        verified = ctx.active(Status.VERIFIED)
        if not verified:
            return
        work = copy_repo(ctx.path)
        try:
            originals: dict[str, str] = {}
            for f in verified:
                path = work / f.file
                originals.setdefault(f.file, path.read_text(encoding="utf-8"))
                tpl = dict(TEMPLATES[f.vuln_class])[f.fix_template]
                new = tpl(path.read_text(encoding="utf-8"), f, ctx.profile)
                if new is None:
                    ctx.log(self.name, f"{f.id}: fix did not re-apply on top of other fixes")
                    continue
                path.write_text(new, encoding="utf-8")
                if f.proof and f.proof.test_code:
                    (work / f.proof.test_file).write_text(f.proof.test_code)
                    ctx.regression_tests[f.proof.test_file] = f.proof.test_code
            report = run_tests(work)
            exploit_ok = all(report.status(exploit_tpl.test_name(f)) == "passed" for f in verified if f.proof and f.proof.test_code)
            no_regress = all(t in report.passed for t in baseline)
            ctx.combined_verified = exploit_ok and no_regress
            ctx.patched_files = {p: (work / p).read_text(encoding="utf-8") for p in originals}
            ctx.combined_patch = "".join(unified_diff(p, originals[p], ctx.patched_files[p]) for p in originals)
            for f in verified:
                f.status = Status.VERIFIED if ctx.combined_verified else Status.FIXED
            ctx.log(self.name, f"combined fix: {len(report.passed)} tests pass, verified={ctx.combined_verified}")
        finally:
            shutil.rmtree(work.parent, ignore_errors=True)


class DecideStage(Stage):
    name = "decide"

    def run(self, ctx: ScanContext) -> ScanContext:
        engines = set()
        for f in ctx.findings:
            if f.status == Status.DISMISSED:
                continue
            f.decision, eng = decide(f)
            engines.add(eng)
        ctx.decision = strictest([f.decision for f in ctx.findings if f.decision])
        ctx.log(self.name, f"decision {ctx.decision.value} (policy {POLICY_VERSION}, engine {', '.join(sorted(engines)) or 'none'})")
        return ctx


class RecordStage(Stage):
    name = "record"

    def __init__(self, persist: bool = True, approver: str | None = None):
        self.persist = persist
        self.approver = approver

    def run(self, ctx: ScanContext) -> ScanContext:
        from ..storage import db
        for f in ctx.findings:
            if f.status != Status.DISMISSED:
                f.controls = cite(f)
        prev = db.last_receipt_hash() if self.persist else None
        envelope = signer.sign(signer.build_statement(ctx, prev, POLICY_VERSION, self.approver))
        sha = signer.envelope_hash(envelope)
        ctx.receipt_id = "R-" + sha[:12].upper()
        if self.persist:
            db.add_receipt(ctx.receipt_id, ctx.scan_id, envelope, sha, prev)
        ctx.log(self.name, f"signed receipt {ctx.receipt_id}")
        ctx.__dict__.setdefault("_envelope", envelope)
        return ctx


DEFAULT_STAGES = [DetectStage, ProveStage, PrioritiseStage, FixVerifyStage, DecideStage]
