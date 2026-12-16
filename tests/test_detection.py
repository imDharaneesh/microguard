from microguard.ai.context_builder import build_slices, find_secret_assignments
from microguard.ai.detector import heuristic_findings, merge
from microguard.ai.llm import redact
from microguard.models import RepoProfile


def by_route(slices):
    return {s.route: s for s in slices}


def test_context_builder_reads_routes(demo_copy):
    s = by_route(build_slices(demo_copy))
    assert s["GET /invoices/<int:invoice_id>"].has_auth is True
    assert s["GET /invoices/<int:invoice_id>"].owner_check is False
    assert s["GET /invoices"].owner_check is True
    assert s["DELETE /admin/invoices/<int:invoice_id>"].has_auth is False
    assert s["GET /search"].sql[0].style == "f-string"


def test_secret_assignment_found(demo_copy):
    found = find_secret_assignments(demo_copy)
    assert [f.name for f in found] == ["PAYMENT_API_KEY"]


def test_heuristics_flag_each_seeded_bug(demo_copy):
    profile = RepoProfile(sensitive_tables=["invoices"])
    found = merge([f for sl in build_slices(demo_copy) for f in heuristic_findings(sl, profile)])
    got = {(f.vuln_class, f.route) for f in found}
    assert ("idor", "GET /invoices/<int:invoice_id>") in got
    assert ("missing_auth", "DELETE /admin/invoices/<int:invoice_id>") in got
    assert ("sqli", "GET /search") in got
    assert not any(r == "GET /invoices" for _, r in got), "safe, owner-scoped route must not be flagged"
    assert not any(r in ("POST /login", "GET /health") for _, r in got), "public routes must not be flagged"


def test_secrets_are_redacted_before_llm():
    fake_stripe = "sk_" + "live_" + "9fK2mQ7xR4tV8bN1cZ6pL3wH5yJ0aD2e"
    text = f'KEY = "{fake_stripe}"'
    assert "sk_live" not in redact(text)


def test_secret_lookalikes_are_not_secrets():
    from microguard.scanners.runners import looks_like_secret

    assert looks_like_secret("sk_" + "live_" + "9fK2mQ7xR4tV8bN1cZ6pL3wH5yJ0aD2e")
    assert looks_like_secret("x9!Vq#2LmZp7Rt$Ws4")
    assert not looks_like_secret("X-Service-Token-Name")
    assert not looks_like_secret("changeme")
    assert not looks_like_secret("this is a sentence 123")
