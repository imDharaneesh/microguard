"""Run a repository's tests in isolation and report per-test results.

docker mode (default in docker-compose): a throwaway container with no network,
a non-root user, CPU/memory/PID limits and a timeout. Code is copied in with
`docker cp`, so no host paths are mounted.

local mode: a subprocess with a timeout. Use it for development and CI only.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from ..config import get_settings

IGNORE = shutil.ignore_patterns(".git", "__pycache__", "node_modules", ".venv", "venv", "*.pyc", ".pytest_cache", "*.db")


@dataclass
class TestReport:
    passed: set[str] = field(default_factory=set)
    failed: dict[str, str] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    ran: bool = False
    duration: float = 0.0
    output: str = ""

    def status(self, name_fragment: str) -> str:
        for bucket, label in ((self.passed, "passed"), (self.failed, "failed"), (self.errors, "error")):
            for k in bucket:
                if k.endswith(name_fragment) or name_fragment in k:
                    return label
        return "missing"

    def message(self, name_fragment: str) -> str:
        for bucket in (self.failed, self.errors):
            for k, v in bucket.items():
                if name_fragment in k:
                    return v
        return ""


def copy_repo(src: Path) -> Path:
    dst = Path(tempfile.mkdtemp(prefix="mg-work-")) / "repo"
    shutil.copytree(src, dst, ignore=IGNORE)
    return dst


def _parse_junit(xml_text: str, report: TestReport) -> None:
    root = ET.fromstring(xml_text)
    for case in root.iter("testcase"):
        name = f"{case.get('classname', '')}::{case.get('name', '')}"
        fail = case.find("failure")
        err = case.find("error")
        if fail is not None:
            report.failed[name] = (fail.get("message") or "") + "\n" + (fail.text or "")[-800:]
        elif err is not None:
            report.errors[name] = (err.get("message") or "") + "\n" + (err.text or "")[-800:]
        elif case.find("skipped") is None:
            report.passed.add(name)
    report.ran = True


def run_tests(workdir: Path, selectors: list[str] | None = None, extra_args: list[str] | None = None) -> TestReport:
    s = get_settings()
    args = ["-m", "pytest", "-q", "-p", "no:cacheprovider", *(extra_args or []), *(selectors or [])]
    if s.sandbox_mode == "docker":
        return _run_docker(workdir, args, s.sandbox_image, s.sandbox_timeout)
    return _run_local(workdir, args, s.sandbox_timeout)


def _run_local(workdir: Path, args: list[str], timeout: int) -> TestReport:
    report = TestReport()
    junit = workdir / f".mg-junit-{uuid.uuid4().hex[:6]}.xml"
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "MG_SANDBOX_RUN": "1"}
    start = time.time()
    try:
        proc = subprocess.run([sys.executable, *args, f"--junitxml={junit}"], cwd=str(workdir), capture_output=True,
                              text=True, timeout=timeout, env=env)
        report.output = (proc.stdout + proc.stderr)[-4000:]
    except subprocess.TimeoutExpired:
        report.output = f"timed out after {timeout}s"
    report.duration = time.time() - start
    if junit.exists():
        _parse_junit(junit.read_text(), report)
        junit.unlink()
    return report


def _docker(*cmd: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *cmd], capture_output=True, text=True, timeout=timeout)


def _run_docker(workdir: Path, args: list[str], image: str, timeout: int) -> TestReport:
    report = TestReport()
    name = f"mg-sbx-{uuid.uuid4().hex[:10]}"
    script = "cd /work && python " + " ".join(f"'{a}'" for a in args) + " --junitxml=/tmp/junit.xml; exit 0"
    start = time.time()
    try:
        created = _docker("create", "--name", name, "--network", "none", "--user", "10001:10001", "--memory", "512m",
                          "--cpus", "1", "--pids-limit", "256", "--security-opt", "no-new-privileges", "--cap-drop", "ALL",
                          "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "MG_SANDBOX_RUN=1", image, "sh", "-c", script)
        if created.returncode != 0:
            report.output = "docker create failed: " + created.stderr[-500:]
            return report
        _docker("cp", f"{workdir}/.", f"{name}:/work")
        run = _docker("start", "-a", name, timeout=timeout)
        report.output = (run.stdout + run.stderr)[-4000:]
        out = Path(tempfile.mkdtemp(prefix="mg-junit-")) / "junit.xml"
        if _docker("cp", f"{name}:/tmp/junit.xml", str(out)).returncode == 0 and out.exists():
            _parse_junit(out.read_text(), report)
    except subprocess.TimeoutExpired:
        report.output = f"sandbox timed out after {timeout}s"
    finally:
        _docker("rm", "-f", name)
        report.duration = time.time() - start
    return report
