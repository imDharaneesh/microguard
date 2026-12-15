"""Shared data contracts: the finding record, scan context and decisions."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class Status(str, Enum):
    CANDIDATE = "candidate"
    SUSPECTED = "suspected"
    CONFIRMED = "confirmed"
    UNCONFIRMED = "unconfirmed"
    DISMISSED = "dismissed"
    FIXED = "fixed"
    VERIFIED = "verified"


class Decision(str, Enum):
    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


SEVERITY = {
    "idor": ("CWE-639", 8.1, "Insecure direct object reference"),
    "missing_auth": ("CWE-862", 9.1, "Missing authorization check"),
    "sqli": ("CWE-89", 9.8, "SQL injection"),
    "secret": ("CWE-798", 7.5, "Hard-coded secret"),
    "ssrf": ("CWE-918", 8.6, "Server-side request forgery"),
    "dependency": ("CWE-1395", 7.0, "Vulnerable third-party library"),
}


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Proof(BaseModel):
    kind: str = "exploit_test"
    test_file: str | None = None
    test_code: str | None = None
    before: str | None = None
    after: str | None = None
    detail: str | None = None


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: "MG-" + uuid.uuid4().hex[:8].upper())
    vuln_class: str
    cwe: str = ""
    title: str = ""
    file: str
    line: int = 0
    route: str | None = None
    function: str | None = None
    status: Status = Status.CANDIDATE
    sources: list[str] = Field(default_factory=list)
    reason: str = ""
    slots: dict[str, Any] = Field(default_factory=dict)
    proof: Proof | None = None
    risk: int = 0
    risk_factors: dict[str, Any] = Field(default_factory=dict)
    fix_patch: str | None = None
    fix_template: str | None = None
    fix_attempts: int = 0
    controls: list[dict[str, str]] = Field(default_factory=list)
    decision: Decision | None = None
    notes: list[str] = Field(default_factory=list)

    def note(self, msg: str) -> None:
        self.notes.append(msg)

    def fill_defaults(self) -> "Finding":
        meta = SEVERITY.get(self.vuln_class)
        if meta:
            if not self.cwe:
                self.cwe = meta[0]
            if not self.title:
                self.title = meta[2]
        return self


class RepoProfile(BaseModel):
    """Per-repository test profile (.microguard.yml), so exploit tests know how to run the app."""

    framework: str = "flask"
    app_factory: str = "app:create_app"
    init_db: str | None = None
    paramstyle: str = "qmark"
    login: dict[str, Any] = Field(default_factory=lambda: {"method": "POST", "path": "/login", "json": {"user_id": "{user_id}"}})
    users: list[int] = Field(default_factory=lambda: [1, 2])
    objects: dict[str, dict[str, Any]] = Field(default_factory=dict)
    auth_decorator: str = "login_required"
    current_user_expr: str = "current_user_id()"
    not_found_call: str = "abort(404)"
    owner_field: str = "owner_id"
    sensitive_tables: list[str] = Field(default_factory=list)
    exposure: str = "public"
    test_command: list[str] = Field(default_factory=lambda: ["-m", "pytest", "-q", "-p", "no:cacheprovider"])
    public_routes: list[str] = Field(default_factory=lambda: ["/login", "/health", "/"])


class ScanContext(BaseModel):
    scan_id: str = Field(default_factory=lambda: "S-" + uuid.uuid4().hex[:10].upper())
    repo: str = "local"
    pr: int | None = None
    head_sha: str | None = None
    repo_path: str
    changed_files: list[str] | None = None
    profile: RepoProfile = Field(default_factory=RepoProfile)
    findings: list[Finding] = Field(default_factory=list)
    decision: Decision | None = None
    combined_patch: str | None = None
    combined_verified: bool = False
    patched_files: dict[str, str] = Field(default_factory=dict)
    regression_tests: dict[str, str] = Field(default_factory=dict)
    receipt_id: str | None = None
    stage_log: list[dict[str, Any]] = Field(default_factory=list)
    created_at: str = Field(default_factory=now_iso)
    timings: dict[str, float] = Field(default_factory=dict)

    @property
    def path(self) -> Path:
        return Path(self.repo_path)

    def log(self, stage: str, msg: str) -> None:
        self.stage_log.append({"stage": stage, "message": msg, "at": now_iso()})

    def active(self, *statuses: Status) -> list[Finding]:
        return [f for f in self.findings if f.status in statuses]
