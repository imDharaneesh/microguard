"""Signed decision receipts: in-toto Statement v1 wrapped in a DSSE envelope.

Default signer: Ed25519 key kept in MG_DATA_DIR/keys (created on first run).
MG_SIGNER=cosign: also signs the statement with `cosign sign-blob` (key pair in
COSIGN_KEY) so receipts can be checked with standard Sigstore tooling.
Receipts are chained: each one stores the hash of the previous receipt, so the
log is tamper-evident as well as append-only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..config import get_settings
from ..models import ScanContext, now_iso

PAYLOAD_TYPE = "application/vnd.in-toto+json"
PREDICATE_TYPE = "https://in-toto.io/attestation/microguard-decision/v1"


def _key_paths() -> tuple[Path, Path]:
    d = get_settings().data_dir / "keys"
    return d / "receipt_signing.key", d / "receipt_signing.pub"


def load_or_create_key() -> Ed25519PrivateKey:
    seed = os.environ.get("MG_SIGNING_SEED", "")
    if seed:
        return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())
    priv_path, pub_path = _key_paths()
    if priv_path.exists():
        return serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    key = Ed25519PrivateKey.generate()
    priv_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(priv_path, 0o600)
    pub_path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return key


def public_key_pem() -> str:
    key = load_or_create_key()
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def key_id(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE pre-authentication encoding."""
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def build_statement(ctx: ScanContext, prev_hash: str | None, policy_version: str, approver: str | None = None) -> dict:
    subject_name = f"{ctx.repo}#pr-{ctx.pr}@{ctx.head_sha or 'local'}" if ctx.pr else f"{ctx.repo}@{ctx.head_sha or 'local'}"
    digest_src = json.dumps([f.model_dump(mode="json", include={"id", "vuln_class", "file", "line", "status", "risk"}) for f in ctx.findings],
                            sort_keys=True).encode()
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": subject_name, "digest": {"sha256": hashlib.sha256((ctx.head_sha or "").encode() + digest_src).hexdigest()}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "scan_id": ctx.scan_id,
            "decision": ctx.decision.value if ctx.decision else None,
            "policy_version": policy_version,
            "decided_at": now_iso(),
            "decided_by": "policy (OPA rules in policy/microguard.rego)",
            "approver": approver,
            "previous_receipt_sha256": prev_hash,
            "findings": [{
                "id": f.id, "class": f.vuln_class, "cwe": f.cwe, "file": f.file, "line": f.line, "route": f.route,
                "status": f.status.value, "risk": f.risk, "decision": f.decision.value if f.decision else None,
                "proof": f.proof.model_dump(exclude={"test_code"}) if f.proof else None,
                "fix_template": f.fix_template, "controls": [c["id"] for c in f.controls],
            } for f in ctx.findings],
        },
    }


def sign(statement: dict) -> dict:
    key = load_or_create_key()
    payload = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    sig = key.sign(pae(PAYLOAD_TYPE, payload))
    envelope = {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode(),
        "signatures": [{"keyid": key_id(key.public_key()), "sig": base64.b64encode(sig).decode()}],
    }
    if get_settings().signer == "cosign":
        envelope["cosign"] = _cosign(payload)
    return envelope


def _cosign(payload: bytes) -> dict:
    if not shutil.which("cosign") or not os.environ.get("COSIGN_KEY"):
        return {"status": "skipped", "reason": "cosign binary or COSIGN_KEY not available"}
    with tempfile.TemporaryDirectory() as d:
        blob = Path(d) / "statement.json"
        blob.write_bytes(payload)
        proc = subprocess.run(["cosign", "sign-blob", "--yes", "--key", os.environ["COSIGN_KEY"], "--tlog-upload=false", str(blob)],
                              capture_output=True, text=True, timeout=60)
        return {"status": "signed" if proc.returncode == 0 else "failed", "signature": proc.stdout.strip()[-200:]}


def envelope_hash(envelope: dict) -> str:
    return hashlib.sha256(json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def verify(envelope: dict, public_pem: str | None = None) -> tuple[bool, str]:
    try:
        pub = serialization.load_pem_public_key((public_pem or public_key_pem()).encode())
        payload = base64.b64decode(envelope["payload"])
        sig = base64.b64decode(envelope["signatures"][0]["sig"])
        pub.verify(sig, pae(envelope["payloadType"], payload))
        json.loads(payload)
        return True, "signature valid"
    except InvalidSignature:
        return False, "signature does not match: the receipt was changed after signing"
    except (KeyError, ValueError, IndexError) as e:
        return False, f"malformed receipt: {e}"


def decode(envelope: dict) -> dict:
    return json.loads(base64.b64decode(envelope["payload"]))
