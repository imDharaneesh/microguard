"""End-to-end: the demo app goes through all seven stages."""

from microguard.models import Decision, Status


def classes(ctx):
    return {f.vuln_class: f for f in ctx.findings}


def test_all_seeded_bugs_found(demo_result):
    assert set(classes(demo_result)) == {"idor", "missing_auth", "sqli", "secret"}


def test_bugs_are_proven_by_running_exploits(demo_result):
    c = classes(demo_result)
    for cls in ("idor", "missing_auth", "sqli"):
        assert c[cls].proof.kind == "exploit_test"
        assert c[cls].proof.before, "the exploit must have succeeded on the vulnerable code"
    assert "user 2 accessed object 1 owned by user 1" in c["idor"].proof.before


def test_fixes_are_verified_and_combined(demo_result):
    assert all(f.status == Status.VERIFIED for f in demo_result.findings)
    assert demo_result.combined_verified
    patch = demo_result.combined_patch
    assert '@login_required' in patch and 'abort(404)' in patch and "LIKE ?" in patch and "os.environ.get" in patch
    assert len(demo_result.regression_tests) == 4


def test_policy_blocks_and_receipt_signed(demo_result):
    assert demo_result.decision == Decision.BLOCK
    assert all(f.decision == Decision.BLOCK for f in demo_result.findings)
    assert demo_result.receipt_id and demo_result.receipt_id.startswith("R-")


def test_controls_are_cited(demo_result):
    c = classes(demo_result)
    assert any(x["id"] == "OWASP-A01-2025" for x in c["idor"].controls)
    assert any(x["id"] == "OWASP-A05-2025" for x in c["sqli"].controls)
    assert any(x["framework"].startswith("ISO/IEC 27001") for x in c["secret"].controls)


def test_safe_repo_is_allowed(tmp_path):
    from microguard.pipeline.orchestrator import scan_path
    (tmp_path / "app.py").write_text(
        "from flask import Flask, jsonify\n\n"
        "def create_app(db_path=None):\n"
        "    app = Flask(__name__)\n\n"
        "    @app.get('/health')\n"
        "    def health():\n"
        "        return jsonify(status='ok')\n\n"
        "    return app\n"
    )
    ctx = scan_path(tmp_path, persist=False)
    assert ctx.findings == []
    assert ctx.decision == Decision.ALLOW


def test_fully_fixed_app_is_not_blocked(demo_copy):
    """After every bug is fixed by hand (including ownership on delete), nothing may be blocked."""
    from microguard.pipeline.orchestrator import scan_path
    src = (demo_copy / "app.py").read_text()
    src = src.replace('PAYMENT_API_KEY = "sk_live_9fK2mQ7xR4tV8bN1cZ6pL3wH5yJ0aD2e"', 'PAYMENT_API_KEY = os.environ.get("PAYMENT_API_KEY", "")')
    src = src.replace("        if row is None:\n            abort(404)\n        return jsonify(dict(row))",
                      "        if row is None or row[\"owner_id\"] != current_user_id():\n            abort(404)\n        return jsonify(dict(row))")
    src = src.replace('    @app.delete("/admin/invoices/<int:invoice_id>")\n', '    @app.delete("/admin/invoices/<int:invoice_id>")\n    @login_required\n')
    src = src.replace('f"SELECT id, customer, amount, owner_id FROM invoices WHERE owner_id = {uid} AND customer LIKE \'%{q}%\'"',
                      '"SELECT id, customer, amount, owner_id FROM invoices WHERE owner_id = ? AND customer LIKE ?", (uid, f"%{q}%")')
    src = src.replace('db.execute("DELETE FROM invoices WHERE id = ?", (invoice_id,))',
                      'db.execute("DELETE FROM invoices WHERE id = ? AND owner_id = ?", (invoice_id, current_user_id()))')
    (demo_copy / "app.py").write_text(src)
    ctx = scan_path(demo_copy, persist=False)
    assert ctx.decision in (Decision.ALLOW, Decision.REVIEW)
    assert not any(f.decision == Decision.BLOCK for f in ctx.findings)


def test_auth_without_ownership_is_still_caught(demo_copy):
    """Adding a login check alone does not stop user 2 deleting user 1's invoice: that is an IDOR."""
    from microguard.pipeline.orchestrator import scan_path
    src = (demo_copy / "app.py").read_text()
    src = src.replace('    @app.delete("/admin/invoices/<int:invoice_id>")\n', '    @app.delete("/admin/invoices/<int:invoice_id>")\n    @login_required\n')
    (demo_copy / "app.py").write_text(src)
    ctx = scan_path(demo_copy, persist=False)
    delete = [f for f in ctx.findings if f.route == "DELETE /admin/invoices/<int:invoice_id>"]
    assert delete and delete[0].vuln_class == "idor" and delete[0].status == Status.VERIFIED


def test_no_exploit_template_means_review(tmp_path):
    """A suspected SSRF has no exploit template yet: it must go to REVIEW, never BLOCK or auto-fix."""
    from microguard.pipeline.orchestrator import scan_path
    (tmp_path / "app.py").write_text(
        "import requests\nfrom flask import Flask, request\n\n"
        "def create_app(db_path=None):\n"
        "    app = Flask(__name__)\n\n"
        "    @app.get('/fetch')\n"
        "    def fetch():\n"
        "        url = request.args.get('url')\n"
        "        return requests.get(url, timeout=5).text\n\n"
        "    return app\n"
    )
    ctx = scan_path(tmp_path, persist=False)
    ssrf = [f for f in ctx.findings if f.vuln_class == "ssrf"]
    assert ssrf and ssrf[0].status == Status.UNCONFIRMED and ssrf[0].decision == Decision.REVIEW
    assert ctx.decision == Decision.REVIEW
