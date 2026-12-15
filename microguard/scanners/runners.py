"""Open-source scanner runners: Semgrep, Gitleaks and pip-audit.

Each runner returns normalised candidate findings. If a scanner binary is not
installed the runner falls back (Gitleaks) or is skipped (Semgrep, pip-audit), and
the skip is recorded in the scan log so results stay honest.
"""

from __future__ import annotations

import json
import math
import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path

from ..models import Finding, Status

RULES = Path(__file__).parent / "rules" / "microguard.yml"


def _run(cmd: list[str], cwd: Path, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)


def semgrep_available() -> bool:
    return shutil.which("semgrep") is not None


def run_semgrep(repo: Path, files: list[str] | None = None, config: str | None = None) -> tuple[list[Finding], str]:
    if not semgrep_available():
        return [], "semgrep not installed; skipped"
    targets = [f for f in (files or ["."]) if f == "." or (repo / f).exists()]
    cmd = ["semgrep", "--config", config or str(RULES), "--json", "--metrics=off", "--quiet", "--disable-version-check", *targets]
    proc = _run(cmd, repo)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return [], f"semgrep output unreadable: {proc.stderr[:200]}"
    out = []
    for r in data.get("results", []):
        meta = r.get("extra", {}).get("metadata", {})
        cls = meta.get("class")
        if not cls:
            continue
        out.append(Finding(
            vuln_class=cls, cwe=meta.get("cwe", ""), file=r["path"].replace("\\", "/").removeprefix("./"),
            line=r["start"]["line"], status=Status.CANDIDATE, sources=["semgrep:" + r["check_id"].split(".")[-1]],
            reason=r.get("extra", {}).get("message", ""),
        ).fill_defaults())
    return out, f"semgrep: {len(out)} results"


def _entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def looks_like_secret(value: str) -> bool:
    """A random-looking credential: long, no spaces, letters and digits mixed, high entropy."""
    return (len(value) >= 12 and not any(c.isspace() for c in value) and any(c.isdigit() for c in value)
            and any(c.isalpha() for c in value) and _entropy(value) >= 3.5)


SECRET_PATTERNS = [
    ("stripe-live-key", re.compile(r"sk_live_[0-9A-Za-z]{16,}")),
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github-token", re.compile(r"gh[pousr]_[0-9A-Za-z]{30,}")),
    ("private-key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("generic-assigned-secret", re.compile(r"(?i)(api_?key|secret|token|passw(?:or)?d)\s*=\s*['\"]([^'\"\s]{12,})['\"]")),
]


def run_gitleaks(repo: Path, files: list[str] | None = None) -> tuple[list[Finding], str]:
    if shutil.which("gitleaks"):
        report = repo / ".mg-gitleaks.json"
        proc = _run(["gitleaks", "detect", "--no-git", "--source", ".", "--report-format", "json", "--report-path", str(report), "--exit-code", "0"], repo)
        out = []
        try:
            for r in json.loads(report.read_text() or "[]"):
                rel = r.get("File", "").replace("\\", "/")
                if files and rel not in files:
                    continue
                out.append(Finding(vuln_class="secret", file=rel, line=r.get("StartLine", 0), status=Status.CANDIDATE,
                                   sources=["gitleaks:" + r.get("RuleID", "secret")], reason=r.get("Description", "Secret detected")).fill_defaults())
        except (OSError, json.JSONDecodeError):
            pass
        finally:
            report.unlink(missing_ok=True)
        return out, f"gitleaks: {len(out)} results ({proc.returncode})"
    out = []
    paths = files or [str(p.relative_to(repo)).replace("\\", "/") for p in repo.rglob("*") if p.is_file() and p.suffix in {".py", ".env", ".cfg", ".ini", ".yml", ".yaml", ".json"}]
    for rel in paths:
        p = repo / rel
        if not p.exists() or any(part in {".git", "node_modules", ".venv", "tests"} for part in Path(rel).parts):
            continue
        for i, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            for rule, rx in SECRET_PATTERNS:
                m = rx.search(line)
                if m:
                    value = m.group(m.lastindex or 0)
                    if rule == "generic-assigned-secret" and not looks_like_secret(value):
                        continue
                    out.append(Finding(vuln_class="secret", file=rel, line=i, status=Status.CANDIDATE,
                                       sources=["secret-scan:" + rule], reason=f"Matches {rule} (entropy {_entropy(value):.1f})").fill_defaults())
                    break
    return out, f"gitleaks not installed; built-in secret scan: {len(out)} results"


def run_pip_audit(repo: Path) -> tuple[list[Finding], str]:
    req = repo / "requirements.txt"
    if not req.exists():
        return [], "pip-audit: no requirements.txt"
    if not shutil.which("pip-audit"):
        return [], "pip-audit not installed; skipped"
    proc = _run(["pip-audit", "-r", "requirements.txt", "-f", "json", "--progress-spinner", "off"], repo, timeout=240)
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return [], f"pip-audit could not run (needs network to PyPI/OSV): {proc.stderr.strip()[:160]}"
    out = []
    for dep in data.get("dependencies", []):
        for v in dep.get("vulns", []):
            cves = [a for a in v.get("aliases", []) if a.startswith("CVE-")]
            out.append(Finding(
                vuln_class="dependency", file="requirements.txt", line=0, status=Status.CANDIDATE, sources=["pip-audit"],
                reason=f"{dep['name']} {dep.get('version', '')}: {v.get('id')} {v.get('description', '')[:160]}",
                slots={"package": dep["name"], "version": dep.get("version"), "vuln_id": v.get("id"), "cves": cves,
                       "fix_versions": v.get("fix_versions", [])},
            ).fill_defaults())
    return out, f"pip-audit: {len(out)} vulnerable packages"
