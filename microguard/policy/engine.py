"""Decide ALLOW / REVIEW / BLOCK with Open Policy Agent.

If OPA_URL is set, every finding is evaluated by the OPA server running
policy/microguard.rego. Without OPA, a Python mirror of the same rules is used
(tests check that both agree). The pull request gets the strictest decision.
"""

from __future__ import annotations

import httpx

from ..config import get_settings
from ..models import Decision, Finding, Status

POLICY_VERSION = "2026-12-v1"
ORDER = {Decision.ALLOW: 0, Decision.REVIEW: 1, Decision.BLOCK: 2}


def policy_input(f: Finding) -> dict:
    status = f.status.value
    if f.status in (Status.FIXED, Status.VERIFIED):
        status = "confirmed"
    if f.status == Status.SUSPECTED:
        status = "unconfirmed"
    return {"status": status, "risk": f.risk, "class": f.vuln_class}


def decide_local(inp: dict) -> Decision:
    if inp["status"] == "confirmed" and inp["risk"] >= 70:
        return Decision.BLOCK
    if inp["status"] == "unconfirmed":
        return Decision.REVIEW
    if inp["risk"] >= 40:
        return Decision.REVIEW
    return Decision.ALLOW


def decide_opa(inp: dict, url: str) -> Decision:
    r = httpx.post(f"{url.rstrip('/')}/v1/data/microguard/decision", json={"input": inp}, timeout=10)
    r.raise_for_status()
    return Decision(r.json()["result"])


def decide(f: Finding) -> tuple[Decision, str]:
    inp = policy_input(f)
    url = get_settings().opa_url
    if url:
        try:
            return decide_opa(inp, url), "opa"
        except (httpx.HTTPError, KeyError, ValueError):
            return decide_local(inp), "local-fallback"
    return decide_local(inp), "local"


def strictest(decisions: list[Decision]) -> Decision:
    return max(decisions, key=lambda d: ORDER[d], default=Decision.ALLOW)
