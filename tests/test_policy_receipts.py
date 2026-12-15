import base64
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from microguard.models import Decision, Finding, ScanContext, Status
from microguard.policy.engine import decide_local, policy_input, strictest
from microguard.receipts import signer

REGO = Path(__file__).resolve().parents[1] / "microguard" / "policy" / "microguard.rego"
CASES = [
    ({"status": "confirmed", "risk": 81}, Decision.BLOCK),
    ({"status": "confirmed", "risk": 70}, Decision.BLOCK),
    ({"status": "confirmed", "risk": 69}, Decision.REVIEW),
    ({"status": "unconfirmed", "risk": 95}, Decision.REVIEW),
    ({"status": "unconfirmed", "risk": 5}, Decision.REVIEW),
    ({"status": "confirmed", "risk": 39}, Decision.ALLOW),
]


@pytest.mark.parametrize("inp,expected", CASES)
def test_python_policy(inp, expected):
    assert decide_local(inp) == expected


@pytest.mark.skipif(not (shutil.which("opa") or Path("/tmp/opa").exists()), reason="opa binary not installed")
@pytest.mark.parametrize("inp,expected", CASES)
def test_rego_policy_matches_python(inp, expected, tmp_path):
    opa = shutil.which("opa") or "/tmp/opa"
    (tmp_path / "in.json").write_text(json.dumps(inp))
    out = subprocess.run([opa, "eval", "-d", str(REGO), "-i", str(tmp_path / "in.json"), "data.microguard.decision", "--format", "raw"],
                         capture_output=True, text=True, check=True).stdout.strip()
    assert out == expected.value


def test_fixed_findings_still_block_original_pr():
    f = Finding(vuln_class="idor", file="app.py", status=Status.VERIFIED, risk=81)
    assert policy_input(f)["status"] == "confirmed"


def test_strictest():
    assert strictest([Decision.ALLOW, Decision.REVIEW, Decision.BLOCK]) == Decision.BLOCK
    assert strictest([]) == Decision.ALLOW


def _ctx():
    ctx = ScanContext(repo="org/app", pr=7, head_sha="deadbeef", repo_path=".")
    ctx.findings = [Finding(vuln_class="sqli", file="app.py", line=9, status=Status.CONFIRMED, risk=98, decision=Decision.BLOCK).fill_defaults()]
    ctx.decision = Decision.BLOCK
    return ctx


def test_receipt_signs_and_verifies():
    env = signer.sign(signer.build_statement(_ctx(), None, "test"))
    ok, _ = signer.verify(env)
    assert ok
    stmt = signer.decode(env)
    assert stmt["_type"] == "https://in-toto.io/Statement/v1"
    assert stmt["predicate"]["decision"] == "BLOCK"


def test_tampered_receipt_fails():
    env = signer.sign(signer.build_statement(_ctx(), None, "test"))
    stmt = signer.decode(env)
    stmt["predicate"]["decision"] = "ALLOW"
    env["payload"] = base64.b64encode(json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode()).decode()
    ok, msg = signer.verify(env)
    assert not ok and "changed" in msg


def test_receipt_log_is_append_only_and_chained():
    from microguard.storage import db
    for i in range(3):
        env = signer.sign(signer.build_statement(_ctx(), db.last_receipt_hash(), "test"))
        db.add_receipt(f"R-{i}", "S-1", env, signer.envelope_hash(env), db.last_receipt_hash())
    ok, n, _ = db.verify_chain()
    assert ok and n == 3
    with db.session() as s:
        row = s.query(db.ReceiptRow).first()
        row.sha256 = "0" * 64
        with pytest.raises(PermissionError):
            s.commit()
