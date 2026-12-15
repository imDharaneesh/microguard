# Testing

```bash
pytest -q            # 35 tests, about 35 seconds, no network or Docker needed
```

| File | What it proves |
|---|---|
| `tests/test_detection.py` | The code-context builder finds routes, params, auth and SQL. Heuristics flag every planted bug in the demo app. Secrets are redacted before anything reaches an LLM. Credential-looking names with non-secret values are not reported as secrets. |
| `tests/test_pipeline_e2e.py` | On the demo app: every planted bug is found and **proven by running an exploit test**; each fix and the combined fix are verified (exploit blocked, no regressions); the decision is BLOCK; the receipt is signed; controls are cited. A safe app is ALLOWed. A fully fixed app is not blocked. Adding login alone still leaves the IDOR caught. A bug with no exploit template goes to REVIEW, not BLOCK. |
| `tests/test_policy_receipts.py` | The Python policy and the OPA Rego policy give the same decision on the same inputs (OPA test skipped if the `opa` binary is missing). The strictest decision wins. Receipts sign and verify; changing one byte makes verification fail; the log refuses updates and deletes and the hash chain is checked. |
| `tests/test_api_github.py` | Webhook HMAC check (good, bad, missing signature). API key enforcement. A full pull-request event against a fake GitHub: check run created, repo fetched, pipeline run, fix PR opened into the head branch, final check posted as `failure` for BLOCK. |

## Other evidence

- **Benchmark:** `docs/BENCHMARK.md` (40 apps, MicroGuard compared with Semgrep alone).
- **Self-tests in generated code:** every confirmed finding leaves an exploit test in the repo's `tests/` folder. It fails before the fix and passes after, so the bug cannot quietly come back.
- **CI:** `.github/workflows/ci.yml` runs the suite on every push and pull request, and builds the dashboard.

## Not covered by automated tests

- Docker sandbox mode (needs a Docker daemon). Run `MG_SANDBOX=docker microguard scan demo-app` with Docker installed.
- A real GitHub App and real LLM calls (need credentials). See `GITHUB_APP_SETUP.md`.
