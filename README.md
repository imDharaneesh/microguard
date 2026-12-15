# MicroGuard

**A merge gate for pull requests that proves a security bug is real before it blocks anything, fixes it, re-tests the fix, and signs a receipt for every decision.**

Most scanners report what *might* be wrong and leave a person to sort out which alerts matter. MicroGuard runs a seven-stage pipeline on every pull request:

| Stage | What happens |
|---|---|
| **Detect** | Semgrep (local rules), a secret scan (Gitleaks or a built-in fallback), pip-audit, plus an AST "code-context builder" that slices each route and an optional LLM reviewer (through a self-hosted LiteLLM gateway) for logic bugs scanners miss: IDOR, missing authorisation, SQL injection, SSRF. |
| **Prove** | For each suspected logic bug MicroGuard writes an exploit test and runs it in a sandbox. If the attack works, the finding is **confirmed**. If it can't be proven, it goes to a human, never straight to "block". |
| **Prioritise** | Risk = severity × proof × exposure × data value (EPSS and CISA KEV for library CVEs). |
| **Fix + Verify** | Up to three fix templates per finding. A fix only counts if the exploit test now passes, every test that passed before still passes, and a re-scan is clean. |
| **Decide** | OPA (Rego) policy: proven and high risk → **BLOCK**; unproven or medium → **REVIEW**; otherwise **ALLOW**. Any stage error → REVIEW (fail-safe, never ALLOW). |
| **Record** | An in-toto attestation in a DSSE envelope, signed with Ed25519 (optional Sigstore cosign), hash-chained into an append-only log, with OWASP / ASVS / NIST SSDF / ISO 27001 controls cited by retrieval. |

It never merges anything. It posts a GitHub check, opens a fix pull request into the author's branch, and keeps the exploit tests as regression tests.

![overview](docs/images/dashboard.png)

| Pull request decision | Proof for one issue |
|---|---|
| ![pull request](docs/images/pull-request.png) | ![proof](docs/images/proof.png) |

## Results (benchmark, offline mode, no LLM)

40 generated Flask apps: 30 with one planted bug, 10 safe look-alikes. Full table in [docs/BENCHMARK.md](docs/BENCHMARK.md).

| | MicroGuard | Semgrep alone (same rules) |
|---|---|---|
| Planted bugs caught | **30/30** (each proven) | 13/30 |
| Bug PRs that would be blocked | **30/30** | 5/30 |
| Safe apps wrongly blocked | **0/10** (1 sent to review) | 1/10 |
| Auto-fixes verified | **30/30** | – |
| Median time per repo | 3.9 s | – |

These are planted bugs in apps we generated, so they show the pipeline works, not real-world accuracy. Run `python benchmark/run.py --cases <folder of real repos>` for an honest check on unseen code.

## Quick start (5 minutes, no Docker, no API keys)

Requires Python 3.10+. On Windows use WSL (Ubuntu) or Docker, because Semgrep does not run natively on Windows.

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e .

microguard scan demo-app --patch fix.diff     # finds, proves and fixes 5 bugs → BLOCK
microguard verify-chain                       # checks every signed receipt
microguard serve                              # dashboard at http://localhost:8000
```

`demo-app/` is a small invoice API with four planted bugs (IDOR on read and delete, missing auth on an admin route, SQL injection, a hard-coded key). Expected output: five findings, all **verified**, decision **BLOCK**, combined fix verified, a signed receipt.

Run the tests: `pytest -q` (34 tests: detection, proof, fixes, policy parity with OPA, receipts, tamper detection, API, webhook).

## Full stack (Docker)

```bash
cp .env.example .env                  # fill in what you need
docker compose build
docker compose up -d                  # api, worker, postgres+pgvector, redis, opa
docker compose --profile llm up -d    # also start the LiteLLM gateway
```

With Docker, set `MG_SANDBOX=docker`: exploit tests then run in a container with no network, a non-root user, all capabilities dropped and memory/CPU/process limits.

## Hosted demo (Render)

`render.yaml` deploys the API, dashboard and webhook endpoint plus a Postgres database: Render → New → Blueprint → pick this repository. On start it scans `demo-app` once so the dashboard has data. Render has no Docker daemon, so exploit tests run in local sandbox mode there: point it only at your own demo repository.

## Using it on a real repository

1. **GitHub App** (recommended): see [docs/GITHUB_APP_SETUP.md](docs/GITHUB_APP_SETUP.md). Each pull request gets a `MicroGuard` check (success / action required / failure) and, on BLOCK, a fix pull request.
2. **GitHub Action**: copy [examples/github-action-merge-gate.yml](examples/github-action-merge-gate.yml). It runs `microguard scan . --fail-on block`.
3. **AI coding agents**: `microguard mcp` starts an MCP server with a `check_change` tool, so an agent can ask "is this change safe to merge?" before opening a PR.

Add a `.microguard.yml` to the repository so MicroGuard knows how to start the app and log in as two users (see `demo-app/.microguard.yml`). Without it, logic bugs can still be found but not proven, so they go to REVIEW rather than BLOCK.

## AI models

All model calls go through a **self-hosted LiteLLM gateway** (`litellm/config.yaml`). The default is the company's own coding model (Qwen2.5-Coder on vLLM), so source code stays inside. Claude, Gemini and OpenAI are opt-in lines in that file. Secrets are redacted before any prompt, output must match a strict JSON schema, and an LLM finding is only a *suspicion* until an exploit test proves it. With `MG_LLM_MODE=offline` (the default) no model is used at all.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, data flow, security and privacy design, scaling
- [docs/BENCHMARK.md](docs/BENCHMARK.md): method and full results
- [docs/TESTING.md](docs/TESTING.md): test suite and what each part covers
- [docs/GITHUB_APP_SETUP.md](docs/GITHUB_APP_SETUP.md): connecting a real repository
- [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md): five-minute demo video plan
- [docs/AI_USAGE.md](docs/AI_USAGE.md): disclosure of AI tools and open-source software used

## Project layout

```
microguard/          the service
  ai/                code-context builder, LLM client, detector
  scanners/          semgrep / secret / pip-audit runners + local semgrep rules
  exploits/          exploit-test templates (IDOR, missing auth, SQLi)
  fixes/             fix templates
  sandbox/           local or docker test runner
  risk/ policy/      risk engine, OPA Rego policy + Python mirror
  compliance/        control catalogue + retrieval (pgvector or keyword)
  receipts/          in-toto / DSSE signing and verification
  storage/           SQLAlchemy models, append-only receipt log
  pipeline/          the seven stages and the orchestrator
  github/            GitHub App client and PR job
  api/               FastAPI app (+ built dashboard in api/static)
  cli.py mcp_server.py
dashboard/           React + Tailwind source for the dashboard
demo-app/            vulnerable sample app
benchmark/           case generator and benchmark runner
tests/               test suite
```

## Limitations

- Exploit templates exist for IDOR, missing authorisation and SQL injection in Flask apps. SSRF and other classes are detected but sent to REVIEW. FastAPI routes are sliced but not yet proven.
- Fix templates cover common patterns. When none applies, the finding is still proven and blocked, and a person writes the fix.
- Proving needs a `.microguard.yml` describing how to start the app and log in.

## Licence

MIT — see [LICENSE](LICENSE).
